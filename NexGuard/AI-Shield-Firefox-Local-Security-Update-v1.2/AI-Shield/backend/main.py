import base64
import binascii
import io
import json
import logging
import zipfile
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
import re

import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator
from starlette.concurrency import run_in_threadpool
from urllib.parse import quote, urlsplit

import access
import auth
import config_check
import file_scan
import installs
import limits
import safe_rewrite
import security_log
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from scanner import scan_prompt, TOKEN_PREFIX, ScanInputTooLarge
from policy import evaluate_policy, rule_for, REDACT_RULES, POLICY_TABLE, CATEGORY_LABELS
from pseudonymizer import CHAT_SEPARATOR, Vault, pseudonymize, restore, split_entities
from database import (
    init_db, save_incident, get_recent_incidents,
    get_shadow_catalog, record_shadow_event, get_shadow_inventory,
    get_shadow_events, update_shadow_tool_status,
    seed_demo_shadow_events,
    get_incident, get_incident_activity, get_incident_context, transition_incident,
    get_intelligence_rows, TransitionError, confirm_warning_incident,
)
from intelligence import (
    categorize_findings, build_intelligence, analyse_incident,
    TRANSITIONS, RESOLUTION_CATEGORIES,
)
from ai.gateway import chat as ai_chat, SUPPORTED_PROVIDERS

logger = logging.getLogger("ai_shield")
logging.basicConfig(level=logging.INFO, format="%(levelname)s:%(name)s: %(message)s")

_schema = {"ready": False}


def prepare_database(attempts: int = 1) -> bool:
    """Schema upgrade + first accounts. On failure the next request that hits the database retries."""
    try:
        init_db(attempts=attempts)
        auth.bootstrap_users()
        _schema["ready"] = True
        logger.info("Database ready.")
    except psycopg.OperationalError as exc:
        logger.error("DATABASE CONNECTION FAILED: %s. Check that the db container is running and that "
                     "POSTGRES_PASSWORD in .env is the one the database volume was created with.",
                     str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__)
    except Exception:
        logger.exception("Database schema init failed")
    return _schema["ready"]


@asynccontextmanager
async def lifespan(_: FastAPI):
    # Secure defaults: refuse to start with placeholder / weak secrets.
    config_check.enforce()
    await run_in_threadpool(prepare_database, 15)   # up to ~30 s while PostgreSQL starts
    yield

_DEBUG = os.getenv("DEBUG", "false").lower() == "true"
app = FastAPI(title="AI Shield API", version="2.1.0",
              description="Secure AI gateway with prompt scanning and policy enforcement",
              lifespan=lifespan,
              # The OpenAPI schema / Swagger UI are only exposed in development.
              docs_url="/docs" if _DEBUG else None, redoc_url=None,
              openapi_url="/openapi.json" if _DEBUG else None)



# ---- No bare "500": database problems get a clear answer and a log line that says what to fix.
DB_DOWN_MSG = "Η βάση δεδομένων δεν είναι διαθέσιμη. Δοκίμασε ξανά σε λίγο (λεπτομέρειες: docker compose logs backend)."


@app.exception_handler(psycopg.errors.UniqueViolation)
async def db_duplicate(_: Request, exc: Exception):
    return JSONResponse({"detail": "Υπάρχει ήδη εγγραφή με αυτά τα στοιχεία."}, status_code=409)


@app.exception_handler(psycopg.Error)
async def db_error(request: Request, exc: Exception):
    if isinstance(exc, psycopg.OperationalError):
        logger.error("Database unavailable on %s %s: %s", request.method, request.url.path,
                     str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__)
        _schema["ready"] = False
    else:
        logger.error("Database error on %s %s", request.method, request.url.path, exc_info=exc)
    # Missing tables/columns (old volume, or the schema step failed at startup): upgrade now.
    if not _schema["ready"] or isinstance(exc, (psycopg.errors.UndefinedTable, psycopg.errors.UndefinedColumn)):
        _schema["ready"] = False
        if await run_in_threadpool(prepare_database, 1):
            return JSONResponse({"detail": "Η βάση ενημερώθηκε. Δοκίμασε ξανά."}, status_code=503)
    return JSONResponse({"detail": DB_DOWN_MSG}, status_code=503)


@app.exception_handler(Exception)
async def unexpected_error(request: Request, exc: Exception):
    logger.error("Unhandled error on %s %s", request.method, request.url.path, exc_info=exc)
    return JSONResponse({"detail": "Εσωτερικό σφάλμα του server (λεπτομέρειες: docker compose logs backend)."},
                        status_code=500)


cors_origins = [o.strip().rstrip("/") for o in os.getenv("CORS_ORIGINS", "http://localhost:8000,http://127.0.0.1:8000").split(",") if o.strip()]
@app.middleware("http")
async def revalidate_dashboards(request, call_next):
    """Dashboards must never be served stale from the browser cache after an upgrade
    (new index.html + old style.css = broken page). "no-cache" = always revalidate (ETag)."""
    response = await call_next(request)
    if not request.url.path.startswith(("/api", "/downloads", "/health")):
        response.headers["Cache-Control"] = "no-cache"
    return response


def _is_page(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix + "/")


@app.middleware("http")
async def require_login_for_dashboards(request, call_next):
    """/app (users) and /admin (admins) are served only to a signed-in session; others go to /login."""
    path = request.url.path
    if _is_page(path, "/app") or _is_page(path, "/admin"):
        user = await run_in_threadpool(session_user_from, request)
        if user is None:
            return RedirectResponse(f"/login/?next={quote(path if path.endswith('/') else path + '/')}", status_code=303)
        if _is_page(path, "/admin") and user["role"] != "admin":
            return RedirectResponse("/app/?denied=admin", status_code=303)
    return await call_next(request)


# Content-Security-Policy for the dashboards. Every script is an external file served
# by this backend (no inline <script>, no on*= attributes, no eval), so script-src is
# 'self' only. Inline style attributes are used for chart colours, hence 'unsafe-inline'
# for styles. Fonts are bundled locally: no third-party origin is allowed anywhere.
DASHBOARD_CSP = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "font-src 'self'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])

@app.middleware("http")
async def security_headers(request, call_next):
    """Defence in depth on every response; the CSP is applied to the HTML dashboards."""
    response = await call_next(request)
    h = response.headers
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("Referrer-Policy", "no-referrer")
    h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
    h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    if not request.url.path.startswith(("/api", "/downloads", "/health")):
        h["Content-Security-Policy"] = DASHBOARD_CSP
    return response


app.add_middleware(
    CORSMiddleware,
    # Only the explicitly configured origins. The dashboards use same-origin requests and the
    # browser extension calls the API from its background worker under host_permissions, so
    # neither needs a wildcard or an extension-origin allow-list.
    allow_origins=cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Accept", "Authorization", "X-Extension-Version"],
)
# DNS-rebinding protection: only known Host headers are served.
ALLOWED_HOSTS = [h.strip() for h in os.getenv("ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if h.strip()]
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)
# Request-size limits (HTTP 413) before any parsing.
app.add_middleware(limits.BodySizeLimitMiddleware)

class ScanRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=20000)
    # The caller's identity comes from its session / extension credential, never from the body.
    tool_name: str = Field(default="unknown", max_length=40, pattern=r"^[A-Za-z0-9 ._-]{1,40}$")
    confirm_warning: bool = False
    warn_incident_id: int | None = None

class ChatMessage(BaseModel):
    role: str
    content: str = Field(min_length=1, max_length=20000)
    @field_validator("role")
    @classmethod
    def valid_role(cls, value):
        if value not in {"user", "assistant"}:
            raise ValueError("role must be user or assistant")
        return value

class ShadowEventRequest(BaseModel):
    domain: str = Field(min_length=3, max_length=255)
    # Legacy fields, ignored: the install and its team come from the extension credential.
    install_id: str | None = Field(default=None, max_length=80)
    team_label: str = Field(default="Unassigned", max_length=40)

    @field_validator("domain")
    @classmethod
    def valid_domain(cls, value):
        value = value.strip().lower().rstrip(".")
        if not re.fullmatch(r"[a-z0-9.-]+", value) or ".." in value or value.startswith("."):
            raise ValueError("domain must be a hostname only; URL paths and schemes are not accepted")
        return value

    @field_validator("install_id")
    @classmethod
    def valid_install_id(cls, value):
        if value is not None and not re.fullmatch(r"[A-Za-z0-9_-]{8,80}", value):
            raise ValueError("invalid extension installation identifier")
        return value

    @field_validator("team_label")
    @classmethod
    def valid_team_label(cls, value):
        value = value.strip() or "Unassigned"
        if not re.fullmatch(r"[\w .-]{1,40}", value):
            raise ValueError("Use a team code/name only; do not enter an employee name")
        return value


class VaultMatch(BaseModel):
    """A value already in the extension's local vault was found again in the prompt.
    Only the pseudonym TYPE and a count are sent, never the value or the token."""
    token_type: str = Field(min_length=2, max_length=30)
    count: int = Field(ge=1, le=1000)

    @field_validator("token_type")
    @classmethod
    def valid_token_type(cls, value):
        value = value.upper().strip()
        if not re.fullmatch(r"[A-Z_]{2,30}", value):
            raise ValueError("Invalid token type")
        return value


TOKEN_TYPE_TO_FINDING = {prefix: ftype for ftype, prefix in TOKEN_PREFIX.items()}
# Finding types the DLP matrix hides as pseudonyms (REDACT / WARN_REDACT).
POLICY_RULES_REDACTABLE = {t for t in CATEGORY_LABELS if rule_for(t) in REDACT_RULES}
SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


# The only AI services AI Shield supports (catalog, extension and Prompt Guard).
# Guarded AI sites. The last four are protected by the extension's generic composer/send
# detection (best effort) and are catalogued as UNAPPROVED so Shadow Radar reports their use.
SUPPORTED_AI_PROVIDERS = {"chatgpt", "gemini", "claude", "copilot", "perplexity", "deepseek", "mistral"}


class ShadowPromptScanRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=20000)
    provider_key: str = Field(min_length=2, max_length=80)
    team_label: str = Field(default="Unassigned", max_length=40)
    confirm_warning: bool = False
    # When confirming a WARN, the id returned by the first scan: that incident is marked
    # "confirmed by the user" instead of logging a second incident.
    warn_incident_id: int | None = None
    vault_matches: list[VaultMatch] = Field(default_factory=list, max_length=50)

    @field_validator("provider_key")
    @classmethod
    def valid_prompt_provider(cls, value):
        value = value.lower().strip()
        if value not in SUPPORTED_AI_PROVIDERS:
            raise ValueError("provider_key must be chatgpt, gemini or claude")
        return value

    @field_validator("team_label")
    @classmethod
    def valid_prompt_team_label(cls, value):
        value = value.strip() or "Unassigned"
        if not re.fullmatch(r"[\w .-]{1,40}", value):
            raise ValueError("Use a team code/name only; do not enter an employee name")
        return value


class ShadowToolStatusRequest(BaseModel):
    status: str
    @field_validator("status")
    @classmethod
    def valid_status(cls, value):
        value = value.upper().strip()
        if value not in {"APPROVED", "UNAPPROVED", "REVIEW"}:
            raise ValueError("status must be APPROVED, UNAPPROVED or REVIEW")
        return value


class IncidentActionRequest(BaseModel):
    action: str
    analyst: str = Field(min_length=2, max_length=60)
    note: str | None = Field(default=None, max_length=1000)
    resolution_category: str | None = None

    @field_validator("action")
    @classmethod
    def valid_action(cls, value):
        value = value.upper().strip()
        if value not in TRANSITIONS:
            raise ValueError("action must be ACKNOWLEDGE, INVESTIGATE or RESOLVE")
        return value

    @field_validator("analyst")
    @classmethod
    def valid_analyst(cls, value):
        value = value.strip()
        if not re.fullmatch(r"[\w .@-]{2,60}", value):
            raise ValueError("Analyst: γράμματα, αριθμοί, κενό, . @ - (2-60 χαρακτήρες)")
        return value

    @field_validator("note")
    @classmethod
    def clean_note(cls, value):
        value = (value or "").strip()
        return value or None

    @field_validator("resolution_category")
    @classmethod
    def valid_resolution(cls, value):
        if value is None or value == "":
            return None
        value = value.upper().strip()
        if value not in RESOLUTION_CATEGORIES:
            raise ValueError("Unknown resolution category")
        return value


class ChatRequest(BaseModel):
    provider: str = Field(default="gemini", max_length=30)
    model: str | None = None
    messages: list[ChatMessage] = Field(min_length=1, max_length=20)
    confirm_warning: bool = False
    warn_incident_id: int | None = None

def same_secret(given: str, expected: str) -> bool:
    """Constant-time comparison that also accepts non-ASCII input (str compare_digest raises TypeError)."""
    return secrets.compare_digest(str(given).encode("utf-8"), str(expected).encode("utf-8"))


def verify_admin(token: str | None):
    expected = os.getenv("ADMIN_API_TOKEN", "")
    if not expected or not token:
        raise HTTPException(status_code=401, detail="Admin authentication required")
    if not same_secret(token, expected):
        raise HTTPException(status_code=401, detail="Invalid admin token")


def session_user_from(request: Request) -> dict | None:
    try:
        return auth.session_user(request.cookies.get(auth.SESSION_COOKIE))
    except Exception:
        logger.exception("Session lookup failed")
        return None


def check_same_origin(request: Request):
    """CSRF defence for cookie-authenticated requests (in addition to SameSite=Lax):
    a browser always sends Origin on cross-site POSTs; it must be this site."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    origin = request.headers.get("origin")
    if origin and urlsplit(origin).netloc != request.headers.get("host", ""):
        raise HTTPException(status_code=403, detail="Cross-site request rejected.")


def require_admin(request: Request, x_admin_token: str | None = Header(default=None)):
    """FastAPI dependency, run BEFORE the body is validated (unauthenticated -> always 401).
    A signed-in admin session can do everything. The static ADMIN_API_TOKEN is limited to
    READ-ONLY automation (GET): it can never create users, change roles, revoke installs or
    change policy, because it carries no personal identity."""
    if x_admin_token:
        verify_admin(x_admin_token)
        if request.method not in ("GET", "HEAD"):
            security_log.event("admin_token_write_denied", path=request.url.path, ip=client_ip(request))
            raise HTTPException(status_code=403, detail="Το ADMIN_API_TOKEN επιτρέπει μόνο ανάγνωση. "
                                                        "Οι αλλαγές γίνονται από συνδεδεμένο διαχειριστή.")
        return
    user = session_user_from(request)
    if user is None:
        raise HTTPException(status_code=401, detail="Admin authentication required")
    if user["role"] != "admin":
        security_log.event("admin_denied", path=request.url.path, user=user["email"])
        raise HTTPException(status_code=403, detail="Admin role required")
    check_same_origin(request)


def require_user(request: Request):
    """Signed-in user (any role) for the Secure AI Chat."""
    user = session_user_from(request)
    if user is None:
        raise HTTPException(status_code=401, detail="Απαιτείται σύνδεση.")
    check_same_origin(request)


# ---------------------------------------------------------------- scan clients
def _lookup_install(uid: str) -> dict | None:
    return installs.get_install_by_uid(uid)


def _revoke_reused(row: dict) -> None:
    installs.revoke(row["id"], "credential reuse detected")
    installs.audit("system", "INSTALL_REVOKED", row["install_uid"], "επαναχρησιμοποίηση παλιού credential (πιθανή κλοπή)")
    security_log.event("install_revoked", reason="credential_reuse", install=row["install_uid"])


def scan_client(request: Request, allow_session: bool = True, allow_install: bool = True) -> access.Client:
    try:
        client = access.resolve_scan_client(
            session_user_from(request) if allow_session else None, request.headers.get("authorization"),
            _lookup_install, _revoke_reused, allow_session=allow_session, allow_install=allow_install)
    except access.AccessDenied as exc:
        security_log.event("access_denied", path=request.url.path, reason=exc.reason, ip=client_ip(request))
        raise HTTPException(status_code=exc.status, detail=exc.detail) from exc
    if client.kind == "user":
        check_same_origin(request)
    return client


def require_scan_client(request: Request) -> access.Client:
    """Dashboard user (session) or enrolled extension. No anonymous scanning."""
    return scan_client(request)


def require_extension(request: Request) -> access.Client:
    """Enrolled browser-extension install only (per-install, revocable credential)."""
    client = scan_client(request, allow_session=False)
    try:
        installs.touch_install(client.install_id, guard_state="on", version=request.headers.get("x-extension-version"))
    except Exception:
        logger.exception("Could not update install heartbeat")
    return client


def enforce_rate(bucket: limits.TokenBucket, client: access.Client, request: Request) -> None:
    if not bucket.allow(client.key):
        security_log.event("rate_limited", path=request.url.path, client=client.audit_id)
        raise HTTPException(status_code=429, detail="Πάρα πολλά αιτήματα. Δοκίμασε ξανά σε λίγο.",
                            headers={"Retry-After": str(bucket.retry_after(client.key))})


def record_event(user_id, provider, action, risk, findings, content_type="text"):
    try:
        return save_incident(user_id=user_id, tool_name=provider, action=action,
                             risk=risk, findings=findings, content_type=content_type)
    except Exception as exc:
        logger.exception("Could not save incident")
        raise HTTPException(status_code=503,
                            detail="Database unavailable - security event could not be logged") from exc

def merge_vault_findings(findings: list[dict], vault_matches: list["VaultMatch"]) -> list[dict]:
    """Add values the extension will hide because they are already in its vault
    (e.g. an ΑΦΜ sent earlier, now mentioned without a label), so the audit records
    the DLP action for that data instead of ALLOW."""
    merged = {f["type"]: dict(f) for f in findings}
    for match in vault_matches:
        ftype = TOKEN_TYPE_TO_FINDING.get(match.token_type)
        if not ftype:
            continue
        current = merged.get(ftype)
        if current is None:
            merged[ftype] = {"type": ftype, "severity": "medium", "count": match.count, "source": "vault"}
        else:
            current["count"] = max(current["count"], match.count)
    return sorted(merged.values(), key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0), f["type"]))


def redact_entities(entities: list[dict]) -> list[dict]:
    """Only values whose DLP rule is REDACT or WARN_REDACT are hidden; ALLOW/WARN-only data
    (names, addresses, health text, contracts) is sent as it is."""
    return [e for e in entities if rule_for(e["type"]) in REDACT_RULES]


def mask_text(text: str, entities: list[dict]) -> str:
    """Irreversible fallback masking for stateless API clients and AI responses."""
    for e in sorted(entities, key=lambda e: -e["start"]):
        text = text[:e["start"]] + f"[REDACTED:{e['type']}]" + text[e["end"]:]
    return text


def guarded_scan(text: str, max_chars: int = limits.MAX_SCAN_REQUEST_CHARS) -> dict:
    """Every scan goes through here: size cap (413), bounded concurrency (503), linear-time scanner."""
    if len(text) > max_chars:
        raise HTTPException(status_code=413, detail=f"Το κείμενο ξεπερνά το όριο των {max_chars} χαρακτήρων.")
    try:
        with limits.text_gate.slot():
            return scan_prompt(text)
    except limits.Busy as exc:
        raise HTTPException(status_code=503, detail="Ο scanner είναι απασχολημένος. Δοκίμασε ξανά σε λίγο.") from exc
    except ScanInputTooLarge as exc:
        raise HTTPException(status_code=413, detail="Το κείμενο είναι υπερβολικά μεγάλο για έλεγχο.") from exc


def policy_check(text: str, user_id: str, provider: str, confirm_warning: bool,
                 vault_matches: list | None = None, warn_incident_id: int | None = None,
                 content_type: str = "text", max_chars: int = limits.MAX_SCAN_REQUEST_CHARS,
                 image: bool = False, offer_rewrite: bool = False):
    scan = guarded_scan(text, max_chars)
    all_entities = scan["entities"]
    if vault_matches:
        scan["findings"] = merge_vault_findings(scan["findings"], vault_matches)
    policy = evaluate_policy(scan["findings"])
    if image and policy["redact_types"] and policy["action"] != "BLOCK":
        # Values cannot be pseudonymized inside a picture: the image itself must not leave.
        policy = {**policy, "action": "BLOCK", "risk": "HIGH",
                  "reason": "Η εικόνα περιέχει " + ", ".join(CATEGORY_LABELS.get(t, t) for t in policy["redact_types"])
                            + " που δεν μπορούν να αφαιρεθούν από την εικόνα. Δεν επισυνάπτεται."}
    action = policy["action"]
    # BLOCK is never forwarded; WARN only after the user confirmed.
    allowed = action in {"ALLOW", "REDACT"} or (action == "WARN" and confirm_warning)
    scan["safe_rewrite"] = None
    if action == "BLOCK" and offer_rewrite:
        # Instead of a dead end: the same text without the forbidden values, re-scanned.
        scan["safe_rewrite"] = safe_rewrite.build_safe_rewrite(text, all_entities, lambda t: guarded_scan(t, max_chars))
    scan["all_entities"] = all_entities
    scan["entities"] = redact_entities(scan["entities"])
    safe_text = mask_text(text, scan["entities"])
    incident = None
    if action == "WARN" and confirm_warning and warn_incident_id:
        try:
            incident = confirm_warning_incident(warn_incident_id, user_id, provider)
        except Exception:
            logger.exception("Could not record WARN confirmation")
    if incident is None:
        incident = record_event(user_id, provider, action, policy["risk"], scan["findings"], content_type)
        if action == "WARN" and confirm_warning:
            try:
                incident = confirm_warning_incident(incident["id"], user_id, provider) or incident
            except Exception:
                logger.exception("Could not record WARN confirmation")
    security_log.event("scan", client=user_id, provider=provider, action=action, risk=policy["risk"],
                       types=[f["type"] for f in scan["findings"]], chars=len(text), content_type=content_type,
                       incident=incident["id"], safe_rewrite=bool(scan["safe_rewrite"]))
    return scan, policy, allowed, safe_text, incident

@app.get("/health")
def health():
    return {"status":"ok","service":"AI Shield","version":"2.1.0"}

@app.get("/api/providers")
def providers():
    return {"providers": SUPPORTED_PROVIDERS}

@app.post("/api/scan")
def scan(request: ScanRequest, http_request: Request, client: access.Client = Depends(require_scan_client)):
    """Authenticated scan (signed-in user or enrolled extension). The audit identity comes
    from the session / credential; a user_id in the body is ignored."""
    enforce_rate(limits.scan_rate, client, http_request)
    scan_result, policy, allowed, safe_prompt, incident = policy_check(
        request.prompt, client.audit_id, request.tool_name,
        request.confirm_warning, warn_incident_id=request.warn_incident_id, offer_rewrite=True)
    return {
        "incident_id": incident["id"], "action": policy["action"],
        "risk": policy["risk"], "reason": policy["reason"],
        "rules": policy["rules"], "redact_types": policy["redact_types"],
        "findings": scan_result["findings"], "forward_allowed": allowed,
        "safe_prompt": safe_prompt if allowed else None,
        "entities": scan_result["entities"] if allowed else [],
        "safe_rewrite": scan_result["safe_rewrite"],
    }


def chat_safe_rewrite(messages: list, all_entities: list[dict]) -> dict | None:
    """Safe version of the LAST message only (the one the user can still edit). Offered only if
    no earlier message contains a blocked value; the re-scan covers the whole context."""
    per = split_entities(all_entities, [len(m.content) for m in messages])
    if any(evaluate_policy([{"type": e["type"]} for e in local])["action"] == "BLOCK" for local in per[:-1]):
        return None
    prefix = "".join(m.content + CHAT_SEPARATOR for m in messages[:-1])

    def scan_in_context(last_text: str) -> dict:
        result = guarded_scan(prefix + last_text)
        shift = len(prefix)
        return {**result, "entities": [{**e, "start": e["start"] - shift, "end": e["end"] - shift}
                                       for e in result["entities"] if e["start"] >= shift]}

    return safe_rewrite.build_safe_rewrite(messages[-1].content, per[-1], scan_in_context)


@app.post("/api/chat", dependencies=[Depends(require_user)])
def chat(request: ChatRequest, http_request: Request):
    user = session_user_from(http_request)
    client = access.client_from_session(user)
    if client is None:
        raise HTTPException(status_code=401, detail="Απαιτείται σύνδεση.")
    enforce_rate(limits.scan_rate, client, http_request)
    provider = request.provider.lower().strip()
    if provider not in SUPPORTED_PROVIDERS:
        raise HTTPException(status_code=400, detail="Μη υποστηριζόμενος AI provider.")
    # Scan the entire context that will be forwarded, not only the latest turn.
    combined = CHAT_SEPARATOR.join(m.content for m in request.messages)
    scan_result, policy, allowed, _, incident = policy_check(
        combined, client.audit_id, provider, request.confirm_warning,
        warn_incident_id=request.warn_incident_id)
    action = policy["action"]
    if not allowed:
        return {
            "status": "blocked" if action == "BLOCK" else "confirmation_required",
            "incident_id": incident["id"], "action": action,
            "risk": policy["risk"], "reason": policy["reason"],
            "findings": scan_result["findings"], "reply": None,
            "safe_rewrite": chat_safe_rewrite(request.messages, scan_result["all_entities"]) if action == "BLOCK" else None,
        }

    # Reversible pseudonymization: one in-memory vault for the whole request, so the
    # same person/AFM/account gets the same token in every message of the context.
    vault = Vault()
    per_message = split_entities(scan_result["entities"], [len(m.content) for m in request.messages])
    outgoing = []
    for message, local in zip(request.messages, per_message, strict=True):
        content = pseudonymize(message.content, local, vault) if local else message.content
        outgoing.append({"role": message.role, "content": content})
    # NO SCAN - NO SEND: verify that no value that had to be hidden is still in the outgoing text.
    for message, local, out in zip(request.messages, per_message, outgoing, strict=True):
        for e in local:
            value = message.content[e["start"]:e["end"]].strip()
            if len(value) >= 4 and value in out["content"]:
                security_log.event("pseudonymization_failed", client=client.audit_id, type=e["type"])
                return {"status": "blocked", "incident_id": incident["id"], "action": "BLOCK", "risk": "HIGH",
                        "reason": "Η ψευδωνυμοποίηση δεν ολοκληρώθηκε με ασφάλεια. Το μήνυμα δεν στάλθηκε.",
                        "findings": scan_result["findings"], "reply": None}

    try:
        answer = ai_chat(provider, request.model, outgoing)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("AI provider request failed")
        message = str(exc)[:300] if _DEBUG else "Ο AI provider δεν ήταν διαθέσιμος. Έλεγξε το API key, τα όρια χρήσης και τη σύνδεση."
        raise HTTPException(status_code=502, detail=message) from exc

    # Scan provider output (still containing tokens) for NEW sensitive data the model
    # produced itself; mask that irreversibly. Then restore the user's own values
    # (this is the gateway's own page, not a third-party AI site).
    response_scan = guarded_scan(answer[:limits.MAX_SCAN_REQUEST_CHARS])
    response_policy = evaluate_policy(response_scan["findings"])
    if response_policy["action"] == "BLOCK":
        answer = "Η απάντηση αποκλείστηκε από το AI Shield επειδή περιείχε ευαίσθητα δεδομένα."
    else:
        answer = mask_text(answer[:limits.MAX_SCAN_REQUEST_CHARS], redact_entities(response_scan["entities"]))
    answer = restore(answer, vault)

    return {
        "status":"ok", "incident_id":incident["id"],
        "action":action, "risk":policy["risk"],
        "reason":policy["reason"], "findings":scan_result["findings"],
        "rules":policy["rules"],
        "reply":answer,
        "pseudonymized_count":len(vault),
        "response_findings":response_scan["findings"],
    }

def with_categories(incident: dict) -> dict:
    return {**incident, **categorize_findings(incident.get("findings"))}


@app.get("/api/admin/incidents", dependencies=[Depends(require_admin)])
def admin_incidents(limit: int = 100, include_auto_closed: bool = False,
                    x_admin_token: str | None = Header(default=None)):
    try:
        rows = get_recent_incidents(max(1, min(limit, 500)), include_auto_closed)
        return {"incidents": [with_categories(r) for r in rows],
                "resolution_categories": RESOLUTION_CATEGORIES}
    except Exception as exc:
        logger.exception("Could not load incidents")
        raise HTTPException(status_code=503, detail="Database unavailable") from exc


@app.get("/api/admin/incidents/{incident_id}", dependencies=[Depends(require_admin)])
def admin_incident_detail(incident_id: int, x_admin_token: str | None = Header(default=None)):
    """Full technical analysis for INVESTIGATE. Metadata only: no prompt, no values."""
    try:
        incident = get_incident(incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        related, provider_status = get_incident_context(incident)
        return {
            "incident": with_categories(incident),
            "analysis": analyse_incident(incident, related, provider_status),
            "activity": get_incident_activity(incident_id),
        }
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Could not load incident detail")
        raise HTTPException(status_code=503, detail="Database unavailable") from exc


@app.post("/api/admin/incidents/{incident_id}/actions", dependencies=[Depends(require_admin)])
def admin_incident_action(incident_id: int, request: IncidentActionRequest, http_request: Request,
                          x_admin_token: str | None = Header(default=None)):
    """ACKNOWLEDGE / INVESTIGATE / RESOLVE. RESOLVE requires a category and a reason."""
    if not x_admin_token:
        user = session_user_from(http_request)
        if user:
            request.analyst = (user["display_name"] or user["email"])[:60]
    rule = TRANSITIONS[request.action]
    if request.action == "RESOLVE":
        if not request.resolution_category:
            raise HTTPException(status_code=422, detail="Το RESOLVE απαιτεί κατηγορία επίλυσης.")
        if not request.note or len(request.note) < 10:
            raise HTTPException(status_code=422, detail="Το RESOLVE απαιτεί αιτιολογία (τουλάχιστον 10 χαρακτήρες).")
    try:
        updated = transition_incident(
            incident_id, request.action, rule["to"], rule["from"], request.analyst,
            request.note, request.resolution_category if request.action == "RESOLVE" else None,
        )
    except TransitionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Could not update incident status")
        raise HTTPException(status_code=503, detail="Database unavailable") from exc
    if updated is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"incident": with_categories(updated)}


# Time windows offered by the dashboard and the trend granularity for each.
INTEL_WINDOWS = {1: 300, 24: 3600, 168: 86400}   # 1 h -> 5 min, 24 h -> 1 h, 7 d -> 1 day


@app.get("/api/admin/policy", dependencies=[Depends(require_admin)])
def admin_policy(x_admin_token: str | None = Header(default=None)):
    """The DLP matrix in force (category -> types -> action), for the dashboard."""
    return {"rows": [{**row, "type_labels": [CATEGORY_LABELS.get(t, t) for t in row["types"]]}
                     for row in POLICY_TABLE]}


@app.get("/api/admin/intelligence", dependencies=[Depends(require_admin)])
def admin_intelligence(hours: int = 24, x_admin_token: str | None = Header(default=None)):
    """Sensitive Data Intelligence: finding counts per category. Never values or prompts.
    hours: 1, 24 or 168 (7 days)."""
    if hours not in INTEL_WINDOWS:
        raise HTTPException(status_code=422, detail="hours must be 1, 24 or 168")
    bucket = INTEL_WINDOWS[hours]
    try:
        return build_intelligence(*get_intelligence_rows(hours, bucket), hours=hours, bucket_seconds=bucket)
    except Exception as exc:
        logger.exception("Could not build intelligence")
        raise HTTPException(status_code=503, detail="Database unavailable") from exc

# --------------------------- AI Shadow Radar ---------------------------

@app.get("/api/shadow/catalog")
def shadow_catalog():
    """Minimal domain catalog consumed by the opt-in browser extension."""
    try:
        return {"tools": get_shadow_catalog()}
    except Exception as exc:
        logger.exception("Could not load Shadow AI catalog")
        raise HTTPException(status_code=503, detail="Shadow AI catalog unavailable") from exc


@app.post("/api/shadow/events")
def ingest_shadow_event(request: ShadowEventRequest, http_request: Request,
                        client: access.Client = Depends(require_extension)):
    enforce_rate(limits.scan_rate, client, http_request)
    try:
        result = record_shadow_event(request.domain, f"install-{client.install_id}", client.team)
        if result is None:
            return {"recorded": False, "recognized": False, "message": "Domain is not in the AI tool catalog"}
        return {"recognized": True, **result}
    except Exception as exc:
        logger.exception("Could not record Shadow AI event")
        raise HTTPException(status_code=503, detail="Shadow AI event could not be recorded") from exc


def _redact_token_types() -> list[str]:
    return sorted({TOKEN_PREFIX.get(t, t) for t in POLICY_RULES_REDACTABLE})


@app.post("/api/shadow/scan-prompt")
def shadow_scan_prompt(request: ShadowPromptScanRequest, http_request: Request,
                       client: access.Client = Depends(require_extension)):
    """Inspect a prompt before an AI website sends it to its provider.

    The raw prompt is processed in memory only. The incident audit stores provider,
    team (bound to the install server-side), policy action/risk and finding types/counts,
    never prompt text or matches.
    """
    enforce_rate(limits.scan_rate, client, http_request)
    scan_result, policy, allowed, safe_prompt, incident = policy_check(
        request.prompt,
        user_id=client.audit_id,
        provider=request.provider_key,
        confirm_warning=request.confirm_warning,
        vault_matches=request.vault_matches,
        warn_incident_id=request.warn_incident_id,
        offer_rewrite=True,
    )
    return {
        "incident_id": incident["id"],
        "provider": request.provider_key,
        "team_label": client.team,
        "action": policy["action"],
        "risk": policy["risk"],
        "reason": policy["reason"],
        "rules": policy["rules"],
        "block_types": policy["block_types"], "warn_types": policy["warn_types"],
        "redact_types": policy["redact_types"],
        # Pseudonym prefixes the extension may apply from its vault (e.g. AFM, IBAN).
        "redact_token_types": _redact_token_types(),
        "findings": scan_result["findings"],
        "forward_allowed": allowed,
        "safe_prompt": safe_prompt if allowed else None,
        # Positions only (code-point offsets + token type) of values whose DLP rule is
        # REDACT / WARN_REDACT. The extension replaces them with [AFM_001]-style tokens.
        "entities": scan_result["entities"] if allowed else [],
        # BLOCK only: the same prompt without the forbidden values (re-scanned, never sent automatically).
        "safe_rewrite": scan_result["safe_rewrite"],
        "credential_rotate": client.rotate,
    }


class ShadowFileScanRequest(BaseModel):
    """A file the user is attaching on an AI website. Sent base64-encoded by the extension
    to this backend; processed in memory (isolated worker), never stored or logged."""
    content_base64: str = Field(min_length=4, max_length=(file_scan.MAX_FILE_BYTES * 4) // 3 + 4096)
    # Used only to detect a disguised file (extension vs real content). Never stored or logged.
    filename: str | None = Field(default=None, max_length=255)
    provider_key: str = Field(min_length=2, max_length=80)
    team_label: str = Field(default="Unassigned", max_length=40)     # legacy, ignored
    confirm_warning: bool = False
    warn_incident_id: int | None = None

    @field_validator("provider_key")
    @classmethod
    def valid_file_provider(cls, value):
        value = value.lower().strip()
        if value not in SUPPORTED_AI_PROVIDERS:
            raise ValueError("Μη υποστηριζόμενος AI provider.")
        return value


def incident_content_type(kind: str) -> str:
    if kind == "pdf":
        return "pdf"
    if kind in file_scan.IMAGE_KINDS:
        return "image"
    if kind in file_scan.OOXML_KINDS or kind in {"xls", "doc"}:
        return "office"
    if kind in file_scan.TEXT_KINDS:
        return "data"
    return "file"


@app.post("/api/shadow/scan-file")
def shadow_scan_file(request: ShadowFileScanRequest, http_request: Request,
                     client: access.Client = Depends(require_extension)):
    """DLP for ANY file attached on ChatGPT / Gemini / Claude, with the same rules as prompts.

    The REAL type is detected from the content (not the name). Supported: PDF, DOCX, XLSX,
    PPTX, XLS, CSV, TXT, JSON, XML, PNG, JPEG, WEBP (images via local OCR).
    upload_original=True  -> the original file may be attached (ALLOW, or WARN confirmed with
                             nothing to pseudonymize).
    text + entities       -> REDACT-type data inside: the file must NOT be attached; the extension
                             pseudonymizes this text locally and puts it in the message instead.
    Anything that cannot be inspected completely is blocked and logged (NO SCAN - NO SEND).
    """
    enforce_rate(limits.file_rate, client, http_request)
    # Size check on the encoded length first (no allocation), then decode only while holding a
    # file slot, so concurrent large uploads cannot multiply memory use.
    if len(request.content_base64) > (file_scan.MAX_FILE_BYTES * 4) // 3 + 4:
        raise HTTPException(status_code=413, detail=f"Το αρχείο ξεπερνά τα {file_scan.MAX_FILE_BYTES // (1024 * 1024)} MB.")
    base = {"provider": request.provider_key, "team_label": client.team, "incident_id": None,
            "findings": [], "entities": [], "text": None, "rules": [], "block_types": [],
            "warn_types": [], "redact_types": [], "redact_token_types": [], "pages": None, "kind": None}
    data = b""
    try:
        with limits.file_gate.slot():
            try:
                data = base64.b64decode(request.content_base64, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise HTTPException(status_code=400, detail="Μη έγκυρο περιεχόμενο αρχείου (base64).") from exc
            if len(data) > file_scan.MAX_FILE_BYTES:
                raise HTTPException(status_code=413,
                                    detail=f"Το αρχείο ξεπερνά τα {file_scan.MAX_FILE_BYTES // (1024 * 1024)} MB.")
            extracted = file_scan.inspect_file(data, request.filename)
    except limits.Busy as exc:
        raise HTTPException(status_code=503, detail="Ο έλεγχος αρχείων είναι απασχολημένος. Δοκίμασε ξανά σε λίγο.") from exc
    except file_scan.FileInspectionError as exc:
        findings = [{"type": "UNINSPECTABLE_FILE", "severity": "high", "count": 1}]
        incident = record_event(client.audit_id, request.provider_key, "BLOCK", "HIGH", findings, "file")
        security_log.event("file_blocked", client=client.audit_id, provider=request.provider_key,
                           reason=exc.code, size=len(data), incident=incident["id"])
        return {**base, "inspection": exc.code, "action": "BLOCK", "risk": "HIGH", "findings": findings,
                "incident_id": incident["id"], "reason": f"{exc.message} Για ασφάλεια δεν αποστέλλεται.",
                "forward_allowed": False, "upload_original": False}
    finally:
        del data
    kind, text = extracted["kind"], extracted.get("text") or ""
    content_type = incident_content_type(kind)
    if not text.strip():
        # Inspected, but there is no text at all (e.g. a photo, or a scan where OCR found nothing).
        findings = [{"type": "NO_TEXT_CONTENT", "severity": "medium", "count": 1}]
        incident = None
        if request.confirm_warning and request.warn_incident_id:
            incident = confirm_warning_incident(request.warn_incident_id, client.audit_id, request.provider_key)
        if incident is None:
            incident = record_event(client.audit_id, request.provider_key, "WARN", "MEDIUM", findings, content_type)
            if request.confirm_warning:
                incident = confirm_warning_incident(incident["id"], client.audit_id, request.provider_key) or incident
        return {**base, "kind": kind, "inspection": "no_text", "pages": extracted.get("pages"), "action": "WARN",
                "risk": "MEDIUM", "findings": findings, "incident_id": incident["id"],
                "reason": "Το αρχείο δεν περιέχει αναγνώσιμο κείμενο, οπότε το περιεχόμενό του (π.χ. φωτογραφία) "
                          "δεν μπορεί να ελεγχθεί πλήρως. Χρειάζεται επιβεβαίωση.",
                "forward_allowed": request.confirm_warning, "upload_original": request.confirm_warning}
    is_image = kind in file_scan.IMAGE_KINDS
    scan_result, policy, allowed, _, incident = policy_check(
        text, user_id=client.audit_id, provider=request.provider_key,
        confirm_warning=request.confirm_warning, warn_incident_id=request.warn_incident_id,
        content_type=content_type, max_chars=file_scan.MAX_TEXT_CHARS, image=is_image)
    entities = scan_result["entities"] if allowed else []
    return {
        **base,
        "kind": kind,
        "inspection": "ocr" if extracted.get("ocr") else "ok",
        "pages": extracted.get("pages"),
        "chars": len(text),
        "incident_id": incident["id"],
        "action": policy["action"], "risk": policy["risk"], "reason": policy["reason"],
        "rules": policy["rules"], "block_types": policy["block_types"],
        "warn_types": policy["warn_types"], "redact_types": policy["redact_types"],
        "redact_token_types": _redact_token_types(),
        "findings": scan_result["findings"],
        "forward_allowed": allowed,
        "upload_original": allowed and not entities,
        # Only when values must be pseudonymized: the text goes back to the user's own browser.
        "text": text if (entities and not is_image) else None,
        "entities": entities if not is_image else [],
    }


class PolicyPreviewRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=5000)


@app.get("/api/shadow/policy")
def shadow_policy(client: access.Client = Depends(require_extension)):
    """DLP matrix for the extension's settings page."""
    return {"rows": [{**row, "type_labels": [CATEGORY_LABELS.get(t, t) for t in row["types"]]}
                     for row in POLICY_TABLE]}


@app.post("/api/shadow/policy-preview")
def shadow_policy_preview(request: PolicyPreviewRequest, http_request: Request,
                          client: access.Client = Depends(require_extension)):
    """Dry run from the extension's settings page: what would the DLP policy do with this text?
    Nothing is stored (no incident) and nothing is sent to any AI provider."""
    enforce_rate(limits.scan_rate, client, http_request)
    scan = guarded_scan(request.prompt)
    policy = evaluate_policy(scan["findings"])
    entities = redact_entities(scan["entities"]) if policy["action"] != "BLOCK" else []
    rewrite = (safe_rewrite.build_safe_rewrite(request.prompt, scan["entities"], guarded_scan)
               if policy["action"] == "BLOCK" else None)
    return {
        "safe_rewrite": rewrite,
        "action": policy["action"], "risk": policy["risk"], "reason": policy["reason"],
        "rules": [{**r, "label": CATEGORY_LABELS.get(r["type"], r["type"])} for r in policy["rules"]],
        "findings": scan["findings"], "entities": entities, "stored": False,
    }


# ------------------------- Extension identity & central policy -------------------------
# The SERVER is the source of truth for the extension's security settings. The extension
# cannot switch Prompt Guard off; it applies this policy and fails closed without it.
EXTENSION_POLICY = {
    "policy_version": "2026-11-29.1",
    "prompt_guard_required": True,
    "user_can_disable": False,
    "file_inspection_required": True,
    "block_unknown_files": True,
    "max_file_bytes": file_scan.MAX_FILE_BYTES,
    "supported_kinds": sorted(file_scan.SUPPORTED_KINDS - {"doc"}),
    # Real values are never written into the AI site's page; they are shown only in the
    # extension's own "Restore" view.
    "restore_in_page": False,
    "fail_closed": True,
}


class EnrollRequest(BaseModel):
    code: str = Field(min_length=16, max_length=40)
    extension_version: str | None = Field(default=None, max_length=20, pattern=r"^[0-9A-Za-z.\-]{1,20}$")


@app.post("/api/extension/enroll")
def extension_enroll(body: EnrollRequest, request: Request):
    """One-time enrolment code (from an admin) -> this install's own credential."""
    ip = client_ip(request)
    if not limits.enroll_rate.allow(f"ip:{ip}"):
        raise HTTPException(status_code=429, detail="Πάρα πολλές προσπάθειες. Δοκίμασε ξανά αργότερα.")
    result = installs.enroll(body.code, body.extension_version)
    if result is None:
        security_log.event("enroll_failed", ip=ip)
        raise HTTPException(status_code=400, detail="Ο κωδικός εγγραφής δεν είναι έγκυρος, έχει λήξει ή έχει χρησιμοποιηθεί.")
    install, credential = result
    installs.audit(install["created_by"] or "admin", "INSTALL_ENROLLED", install["install_uid"], f"ομάδα {install['team_label']}")
    security_log.event("install_enrolled", install=install["install_uid"], team=install["team_label"])
    return {"credential": credential, "install_uid": install["install_uid"], "team_label": install["team_label"],
            "expires_at": install["expires_at"], "policy": EXTENSION_POLICY}


@app.post("/api/extension/rotate")
def extension_rotate(request: Request, client: access.Client = Depends(require_extension)):
    """New secret for this install; the old one stops working at once (reuse => revocation)."""
    result = installs.rotate(client.install_id, client.install_hash)
    if result is None:
        raise HTTPException(status_code=409, detail="Η ανανέωση των credentials δεν ήταν δυνατή.")
    credential, expires = result
    security_log.event("install_rotated", client=client.audit_id)
    return {"credential": credential, "expires_at": expires}


@app.get("/api/extension/policy")
def extension_policy(client: access.Client = Depends(require_extension)):
    return {**EXTENSION_POLICY, "team_label": client.team, "credential_rotate": client.rotate}


class EnrollCodeRequest(BaseModel):
    team_label: str = Field(default="Unassigned", max_length=40)

    @field_validator("team_label")
    @classmethod
    def valid_team(cls, value):
        value = value.strip() or "Unassigned"
        if not re.fullmatch(r"[\w .-]{1,40}", value):
            raise ValueError("Use a team code/name only; do not enter an employee name")
        return value


@app.post("/api/admin/installs/enroll-code", dependencies=[Depends(require_admin)])
def admin_create_enroll_code(body: EnrollCodeRequest, request: Request):
    actor, _ = admin_actor(request)
    code, expires = installs.create_enrollment_code(body.team_label, actor)
    installs.audit(actor, "ENROLL_CODE_CREATED", body.team_label, f"λήγει {expires.isoformat(timespec='minutes')}")
    # Shown once; only its hash is stored.
    return {"code": code, "team_label": body.team_label, "expires_at": expires}


@app.get("/api/admin/installs", dependencies=[Depends(require_admin)])
def admin_list_installs():
    return {"installs": installs.list_installs()}


class RevokeRequest(BaseModel):
    reason: str = Field(default="revoked by admin", min_length=3, max_length=120)


@app.post("/api/admin/installs/{install_id}/revoke", dependencies=[Depends(require_admin)])
def admin_revoke_install(install_id: int, body: RevokeRequest, request: Request):
    actor, _ = admin_actor(request)
    row = installs.revoke(install_id, body.reason)
    if row is None:
        raise HTTPException(status_code=404, detail="Install not found")
    installs.audit(actor, "INSTALL_REVOKED", row["install_uid"], body.reason)
    security_log.event("install_revoked", reason="admin", install=row["install_uid"], actor=actor)
    return {"ok": True, "install_uid": row["install_uid"], "revoked_at": row["revoked_at"]}


@app.get("/api/admin/security-audit", dependencies=[Depends(require_admin)])
def admin_security_audit(limit: int = 100):
    return {"events": installs.recent_audit(max(1, min(limit, 500)))}


@app.get("/api/admin/shadow/inventory", dependencies=[Depends(require_admin)])
def admin_shadow_inventory(x_admin_token: str | None = Header(default=None)):
    try:
        return {"tools": get_shadow_inventory()}
    except Exception as exc:
        logger.exception("Could not load Shadow AI inventory")
        raise HTTPException(status_code=503, detail="Shadow AI inventory unavailable") from exc


@app.get("/api/admin/shadow/events", dependencies=[Depends(require_admin)])
def admin_shadow_events(limit: int = 100, x_admin_token: str | None = Header(default=None)):
    try:
        return {"events": get_shadow_events(max(1, min(limit, 500)))}
    except Exception as exc:
        logger.exception("Could not load Shadow AI events")
        raise HTTPException(status_code=503, detail="Shadow AI events unavailable") from exc


@app.patch("/api/admin/shadow/tools/{tool_id}", dependencies=[Depends(require_admin)])
def admin_update_shadow_tool(tool_id: int, request: ShadowToolStatusRequest, http_request: Request):
    actor, _ = admin_actor(http_request)
    try:
        tool = update_shadow_tool_status(tool_id, request.status)
        if tool is not None:
            installs.audit(actor, "AI_TOOL_STATUS", tool["domain"], request.status)
    except Exception as exc:
        logger.exception("Could not update Shadow AI policy")
        raise HTTPException(status_code=503, detail="Could not update AI tool status") from exc
    if tool is None:
        raise HTTPException(status_code=404, detail="AI tool not found")
    return {"tool": tool}


@app.post("/api/admin/shadow/demo-seed", dependencies=[Depends(require_admin)])
def admin_seed_shadow_demo(x_admin_token: str | None = Header(default=None)):
    try:
        count = seed_demo_shadow_events()
        return {"inserted": count, "source": "synthetic-demo"}
    except Exception as exc:
        logger.exception("Could not seed synthetic Shadow AI events")
        raise HTTPException(status_code=503, detail="Could not create demo events") from exc


# --------------------- Browser extension download ---------------------
def _find_extension_dir():
    candidates = [os.getenv("EXTENSION_DIR"),
                  Path(__file__).resolve().parent / "browser-extension",
                  Path(__file__).resolve().parent.parent / "browser-extension"]
    for candidate in candidates:
        if candidate and (Path(candidate) / "firefox" / "manifest.json").is_file():
            return Path(candidate)
    return None


EXTENSION_DIR = _find_extension_dir()
EXTENSION_BROWSERS = {"firefox": "Mozilla Firefox (121+)", "chrome": "Google Chrome / Edge / Brave"}


_ZIP_CACHE: dict[tuple[str, str], bytes] = {}


def _extension_zip(browser: str) -> bytes:
    """Zip of the extension folder, built once per browser+version (cached), so unauthenticated
    callers cannot make the server rebuild archives on every request.
    manifest.json sits at the root of the archive (required by Firefox and Chrome)."""
    folder = EXTENSION_DIR / browser
    version = json.loads((folder / "manifest.json").read_text(encoding="utf-8")).get("version", "")
    cached = _ZIP_CACHE.get((browser, version))
    if cached is not None:
        return cached
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(folder.rglob("*")):
            if path.is_file() and not path.name.startswith(".") and "__pycache__" not in path.parts:
                zf.write(path, path.relative_to(folder).as_posix())
    _ZIP_CACHE[(browser, version)] = buf.getvalue()
    return _ZIP_CACHE[(browser, version)]


@app.get("/api/extension/info")
def extension_info():
    """Version and availability of the browser extension downloads (no secrets)."""
    if not EXTENSION_DIR:
        return {"available": False, "builds": []}
    builds = []
    for key, label in EXTENSION_BROWSERS.items():
        manifest = EXTENSION_DIR / key / "manifest.json"
        if manifest.is_file():
            data = json.loads(manifest.read_text(encoding="utf-8"))
            builds.append({"browser": key, "label": label, "version": data.get("version"),
                           "file": f"ai-shield-{key}.zip", "url": f"/downloads/ai-shield-{key}.zip",
                           "size_kb": round(len(_extension_zip(key)) / 1024)})
    return {"available": bool(builds), "builds": builds}


@app.get("/downloads/ai-shield-{browser}.zip", include_in_schema=False)
def download_extension(browser: str):
    if browser not in EXTENSION_BROWSERS or not EXTENSION_DIR or not (EXTENSION_DIR / browser).is_dir():
        raise HTTPException(status_code=404, detail="Extension build not found")
    version = json.loads((EXTENSION_DIR / browser / "manifest.json").read_text(encoding="utf-8")).get("version", "")
    return Response(content=_extension_zip(browser), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="ai-shield-{browser}-{version}.zip"',
                             "Cache-Control": "no-store"})


# =============================== Accounts (/login) ===============================
class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=200)
    remember: bool = False
    next: str | None = Field(default=None, max_length=200)


class ResetRequest(BaseModel):
    token: str = Field(min_length=20, max_length=100)
    password: str = Field(min_length=1, max_length=200)


def safe_next(path: str | None, user: dict | None = None) -> str:
    """Only same-site relative paths (no open redirect); default by role."""
    default = "/admin/" if user and user["role"] == "admin" else "/app/"
    if not path or not path.startswith("/") or path.startswith("//") or "\\" in path or "://" in path:
        return default
    if path.startswith("/admin") and user and user["role"] != "admin":
        return "/app/"
    if not (path.startswith("/app") or path.startswith("/admin")):
        return default
    return path


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def with_session(response: Response, request: Request, token: str, max_age: int) -> Response:
    # Secure when served over HTTPS, when forced, or when the public URL is HTTPS (TLS terminated
    # by a reverse proxy whose X-Forwarded-Proto is not trusted by uvicorn).
    secure = (request.url.scheme == "https" or os.getenv("COOKIE_SECURE", "").lower() == "true"
              or os.getenv("PUBLIC_BASE_URL", "").lower().startswith("https://"))
    response.set_cookie(auth.SESSION_COOKIE, token, max_age=max_age, httponly=True,
                        samesite="lax", secure=secure, path="/")
    return response


def base_url(request: Request) -> str:
    return (os.getenv("PUBLIC_BASE_URL") or str(request.base_url)).rstrip("/")


@app.get("/api/auth/config")
def auth_config():
    """What the login page can offer (no secrets)."""
    return {"password_reset_email": auth.mail_configured(), "password_min": auth.PASSWORD_MIN}


@app.post("/api/auth/login")
def auth_login(body: LoginRequest, request: Request):
    check_same_origin(request)
    email, ip = auth.normalize_email(body.email), client_ip(request)
    if auth.login_by_email.blocked(email) or auth.login_by_ip.blocked(ip):
        security_log.event("login_throttled", user=email, ip=ip)
        raise HTTPException(status_code=429, detail="Πολλές αποτυχημένες προσπάθειες. Δοκίμασε ξανά σε 15 λεπτά.")
    user = auth.get_user_by_email(email)
    ok = auth.verify_password(body.password, user["password_hash"] if user else None)
    if not ok or user is None or user["disabled"]:
        auth.login_by_email.hit(email)
        auth.login_by_ip.hit(ip)
        security_log.event("login_failed", user=email, ip=ip)
        # Same message whether the email exists, the password is wrong or the account is disabled.
        raise HTTPException(status_code=401, detail="Λάθος email ή κωδικός.")
    auth.login_by_email.clear(email)
    token, max_age = auth.create_session(user["id"], body.remember)
    security_log.event("login_ok", user=email, ip=ip)
    payload = {"user": auth.public_user(user), "redirect": safe_next(body.next, user)}
    return with_session(JSONResponse(payload), request, token, max_age)


@app.post("/api/auth/logout")
def auth_logout(request: Request):
    check_same_origin(request)
    auth.delete_session(request.cookies.get(auth.SESSION_COOKIE))
    response = JSONResponse({"ok": True})
    response.delete_cookie(auth.SESSION_COOKIE, path="/")
    return response


@app.get("/api/auth/me")
def auth_me(request: Request):
    user = session_user_from(request)
    if user is None:
        return {"user": None}          # not signed in (the public pages ask this on every load)
    return {"user": {"id": user["id"], "email": user["email"], "name": user["display_name"], "role": user["role"]}}


@app.post("/api/auth/reset")
def auth_reset(body: ResetRequest, request: Request):
    check_same_origin(request)
    if (problem := auth.password_problem(body.password)):
        raise HTTPException(status_code=422, detail=problem)
    link = auth.consume_reset(body.token)
    if link is None:
        raise HTTPException(status_code=400, detail="Ο σύνδεσμος δεν είναι έγκυρος ή έχει λήξει. Ζήτησε νέο.")
    user_id = link["user_id"]
    auth.set_password(user_id, body.password)
    auth.delete_user_sessions(user_id)          # sign out everywhere
    if link["purpose"] == "invite":
        user = auth.get_user(user_id)
        if user:
            auth.log_activity(user["email"], "ACTIVATE", user["email"], "ενεργοποίηση από πρόσκληση")
        return {"ok": True, "message": "Ο λογαριασμός σου ενεργοποιήθηκε. Συνδέσου με τον κωδικό που όρισες."}
    return {"ok": True, "message": "Ο κωδικός άλλαξε. Συνδέσου με τον νέο κωδικό."}



# ============================ Users (Admin Console → Χρήστες) ============================
NAME_BAD = re.compile(r"[<>\x00-\x1f\x7f]")


class UserCreateRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    name: str = Field(default="", max_length=80)
    role: str = Field(default="user")

    @field_validator("email")
    @classmethod
    def valid_user_email(cls, value):
        value = auth.normalize_email(value)
        if not auth.valid_email(value):
            raise ValueError("Μη έγκυρο email.")
        return value

    @field_validator("name")
    @classmethod
    def valid_user_name(cls, value):
        value = value.strip()
        if NAME_BAD.search(value):
            raise ValueError("Το όνομα περιέχει μη επιτρεπτούς χαρακτήρες.")
        return value

    @field_validator("role")
    @classmethod
    def valid_user_role(cls, value):
        if value not in ("user", "admin"):
            raise ValueError("Ο ρόλος πρέπει να είναι user ή admin.")
        return value


class UserUpdateRequest(BaseModel):
    role: str | None = None
    disabled: bool | None = None
    name: str | None = Field(default=None, max_length=80)

    @field_validator("role")
    @classmethod
    def valid_update_role(cls, value):
        if value is not None and value not in ("user", "admin"):
            raise ValueError("Ο ρόλος πρέπει να είναι user ή admin.")
        return value

    @field_validator("name")
    @classmethod
    def valid_update_name(cls, value):
        if value is None:
            return value
        value = value.strip()
        if not value or NAME_BAD.search(value):
            raise ValueError("Μη έγκυρο όνομα.")
        return value


def admin_actor(request: Request) -> tuple[str, int | None]:
    """Who is acting: the signed-in admin (email, id), or the API token."""
    user = session_user_from(request) if not request.headers.get("x-admin-token") else None
    return (user["email"], user["id"]) if user else ("API token", None)


ROLE_EL = {"admin": "Διαχειριστής", "user": "Χρήστης"}


def send_invitation(request: Request, user: dict, actor: str) -> dict:
    token = auth.create_reset(user["id"], "invite")
    link = f"{base_url(request)}/login/#invite={token}"
    text = (f"Γεια σου {user['display_name']},\n\nΣε προσκάλεσαν στο NexGuard ως {ROLE_EL[user['role']]}.\n"
            f"Όρισε τον κωδικό σου μέσα σε {auth.INVITE_HOURS} ώρες:\n\n{link}\n\n"
            "— NexGuard")
    sent = auth.send_mail(user["email"], "NexGuard · Πρόσκληση στην πλατφόρμα", text)
    auth.log_activity(actor, "INVITE", user["email"], "email πρόσκλησης" if sent else "σύνδεσμος πρόσκλησης (χωρίς email)")
    # Without SMTP the admin gets the link to pass on; with SMTP it travels only by email.
    return {"invite_sent": sent, "invite_link": None if sent else link, "invite_hours": auth.INVITE_HOURS}


def user_view(u: dict) -> dict:
    status = "disabled" if u["disabled"] else ("invited" if not u["has_password"] and not u["has_google"] else "active")
    return {"id": u["id"], "email": u["email"], "name": u["name"], "role": u["role"], "status": status,
            "password": u["has_password"], "google": u["has_google"], "created_at": u["created_at"],
            "last_login_at": u["last_login_at"], "invite_expires_at": u["invite_expires_at"],
            "active_sessions": int(u["active_sessions"] or 0)}


@app.get("/api/admin/users", dependencies=[Depends(require_admin)])
def admin_users(request: Request):
    actor, me_id = admin_actor(request)
    return {"users": [user_view(u) for u in auth.list_users()], "activity": auth.recent_activity(30),
            "me": me_id, "mail_configured": auth.mail_configured(), "invite_hours": auth.INVITE_HOURS}


@app.post("/api/admin/users", dependencies=[Depends(require_admin)])
def admin_create_user(body: UserCreateRequest, request: Request):
    actor, _ = admin_actor(request)
    if auth.get_user_by_email(body.email):
        raise HTTPException(status_code=409, detail="Υπάρχει ήδη λογαριασμός με αυτό το email.")
    try:
        user = auth.create_user(body.email, body.name or body.email.split("@")[0], body.role, None)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    auth.log_activity(actor, "CREATE", user["email"], ROLE_EL[user["role"]])
    return {"user": {"id": user["id"], "email": user["email"], "name": user["display_name"], "role": user["role"]},
            **send_invitation(request, user, actor)}


def _target(user_id: int) -> dict:
    user = auth.get_user(user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="Ο λογαριασμός δεν βρέθηκε.")
    return user


@app.patch("/api/admin/users/{user_id}", dependencies=[Depends(require_admin)])
def admin_update_user(user_id: int, body: UserUpdateRequest, request: Request):
    actor, me_id = admin_actor(request)
    user = _target(user_id)
    loses_admin = user["role"] == "admin" and not user["disabled"] and (
        (body.role is not None and body.role != "admin") or body.disabled is True)
    if loses_admin and user_id == me_id:
        raise HTTPException(status_code=409, detail="Δεν μπορείς να αφαιρέσεις τη δική σου πρόσβαση διαχειριστή.")
    if loses_admin and auth.active_admins_except(user_id) == 0:
        raise HTTPException(status_code=409, detail="Πρέπει να μείνει τουλάχιστον ένας ενεργός διαχειριστής.")
    auth.update_user(user_id, body.role, body.disabled, body.name)
    if body.role is not None and body.role != user["role"]:
        auth.log_activity(actor, "ROLE", user["email"], f"{ROLE_EL[user['role']]} → {ROLE_EL[body.role]}")
        auth.delete_user_sessions(user_id)          # privilege change: sign in again with the new role
    if body.disabled is not None and body.disabled != user["disabled"]:
        auth.log_activity(actor, "DISABLE" if body.disabled else "ENABLE", user["email"])
        if body.disabled:
            auth.delete_user_sessions(user_id)      # signed out immediately
    if body.name is not None and body.name != user["display_name"]:
        auth.log_activity(actor, "RENAME", user["email"], body.name)
    return {"ok": True}


@app.post("/api/admin/users/{user_id}/invite", dependencies=[Depends(require_admin)])
def admin_reinvite_user(user_id: int, request: Request):
    """New invitation link (also usable as an admin-initiated password reset). Old links stop working."""
    actor, _ = admin_actor(request)
    user = _target(user_id)
    if user["disabled"]:
        raise HTTPException(status_code=409, detail="Ο λογαριασμός είναι απενεργοποιημένος.")
    return send_invitation(request, user, actor)


@app.delete("/api/admin/users/{user_id}", dependencies=[Depends(require_admin)])
def admin_delete_user(user_id: int, request: Request):
    actor, me_id = admin_actor(request)
    user = _target(user_id)
    if user_id == me_id:
        raise HTTPException(status_code=409, detail="Δεν μπορείς να διαγράψεις τον δικό σου λογαριασμό.")
    if user["role"] == "admin" and not user["disabled"] and auth.active_admins_except(user_id) == 0:
        raise HTTPException(status_code=409, detail="Πρέπει να μείνει τουλάχιστον ένας ενεργός διαχειριστής.")
    auth.delete_user(user_id)
    auth.log_activity(actor, "DELETE", user["email"], ROLE_EL[user["role"]])
    return {"ok": True}


def _find_frontend_dir():
    candidates = [os.getenv("FRONTEND_DIR"),
                  Path(__file__).resolve().parent / "frontend",
                  Path(__file__).resolve().parent.parent / "frontend"]
    for candidate in candidates:
        if candidate and Path(candidate).is_dir():
            return Path(candidate)
    return None

FRONTEND_DIR = _find_frontend_dir()
if FRONTEND_DIR:
    # nexguard.com/ (public website) -> /login -> /app (users) and /admin (admins)
    for mount_path, folder in (("/app", "user-dashboard"), ("/admin", "technical-dashboard"),
                               ("/login", "login"), ("/assets", "shared"), ("/", "website")):
        if (FRONTEND_DIR / folder).is_dir():
            app.mount(mount_path, StaticFiles(directory=FRONTEND_DIR / folder, html=True), name=folder)
