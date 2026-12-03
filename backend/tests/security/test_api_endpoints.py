"""API-level security behaviour: the real endpoint functions (api/ routers) and dependencies, with the
database replaced by in-memory fakes. Covers authentication / authorization bypass attempts,
session abuse, size limits, rate limits, fail-closed behaviour and the file / chat flows."""
import base64
import io
import itertools
import os
from datetime import datetime, timedelta, UTC

import pytest

from security import fastapi_shim

fastapi_shim.install()
os.environ.setdefault("DATABASE_URL", "postgresql://unused")
import main  # noqa: E402,F401  (builds the app: every router is included)
from identity import auth  # noqa: E402
from dlp import file_scan  # noqa: E402
from dlp import handoffs  # noqa: E402
from dlp import honeytokens  # noqa: E402
from identity import installs  # noqa: E402
from api import deps, routes_auth, routes_extension, routes_scan, routes_shadow, schemas, services  # noqa: E402
from identity import credentials as cred  # noqa: E402
from core import limits  # noqa: E402
from fastapi import HTTPException  # noqa: E402
from starlette.requests import Request  # noqa: E402
from security.helpers import AFM, CARD, IBAN  # noqa: E402


# ------------------------------------------------------------------ fakes
class FakeDB:
    def __init__(self):
        self.incidents, self.revoked, self.audit, self.ids = [], [], [], itertools.count(1)
        self.secret = cred.new_secret()
        self.install = {"id": 11, "install_uid": "I" * 24, "secret_hash": cred.sha256(self.secret),
                        "previous_secret_hash": None, "team_label": "Finance",
                        "expires_at": datetime.now(UTC) + timedelta(days=20), "revoked_at": None}
        self.sessions = {"good-session": {"id": 1, "email": "maria@corp.gr", "display_name": "Μαρία", "role": "user"},
                         "admin-session": {"id": 2, "email": "admin@corp.gr", "display_name": "Admin", "role": "admin"}}

    def save_incident(self, user_id, tool_name, action, risk, findings, content_type="text", install_id=None, decision=None,
                      policy_version=None):
        row = {"id": next(self.ids), "user_id": user_id, "tool_name": tool_name, "action": action, "risk": risk,
               "findings": findings, "content_type": content_type, "install_id": install_id, "decision": decision,
               "policy_version": policy_version}
        self.incidents.append(row)
        return row

    def credential(self):
        return "Bearer " + cred.format_credential(self.install["install_uid"], self.secret)


@pytest.fixture
def db(monkeypatch):
    fake = FakeDB()
    monkeypatch.setattr(services, "save_incident", fake.save_incident)
    monkeypatch.setattr(services, "confirm_warning_incident", lambda *a: None)
    monkeypatch.setattr(routes_shadow, "confirm_warning_incident", lambda *a: None)
    monkeypatch.setattr(installs, "get_install_by_uid", lambda uid: fake.install if uid == fake.install["install_uid"] else None)
    monkeypatch.setattr(installs, "touch_install", lambda *a, **k: None)
    monkeypatch.setattr(installs, "revoke", lambda iid, reason: fake.revoked.append((iid, reason)) or fake.install)
    monkeypatch.setattr(installs, "audit", lambda *a, **k: fake.audit.append(a))
    monkeypatch.setattr(auth, "session_user", lambda tok: fake.sessions.get(tok))
    # Innovations default to "nothing planted / every provider approved" (own tests in test_innovations.py)
    monkeypatch.setattr(honeytokens, "find", lambda text, entities: [])
    monkeypatch.setattr(handoffs, "provider_status", lambda key: "APPROVED")
    # fresh limiters per test
    monkeypatch.setattr(limits, "scan_rate", limits.TokenBucket(60, 60, 20))
    monkeypatch.setattr(limits, "file_rate", limits.TokenBucket(10, 60, 5))
    return fake


def req(method="POST", path="/api/scan", headers=None, cookie=None, origin=None):
    h = dict(headers or {})
    h.setdefault("host", "localhost:8000")
    if cookie:
        h["cookie"] = f"ng_session={cookie}"
    if origin:
        h["origin"] = origin
    scope = {"type": "http", "method": method, "path": path, "scheme": "http", "query_string": b"",
             "headers": [(k.lower().encode(), v.encode()) for k, v in h.items()], "client": ("127.0.0.1", 5000)}
    return Request(scope)


def expect_status(fn, status):
    with pytest.raises(HTTPException) as e:
        fn()
    assert e.value.status_code == status, e.value.detail
    return e.value


# ------------------------------------------------------------------ authentication / authorization
def test_scan_without_identity_is_401(db):
    """The formerly anonymous /api/scan now rejects callers with no session and no credential.
    Expected: 401"""
    expect_status(lambda: deps.require_scan_client(req()), 401)


def test_scan_with_legacy_shared_token_is_401(db):
    """The old shared extension token is no longer accepted anywhere.
    Expected: 401"""
    expect_status(lambda: deps.require_scan_client(req(headers={"Authorization": "Bearer my_token",
                                                                "X-Discovery-Token": "my_token"})), 401)


def test_scan_with_forged_session_cookie_is_401(db):
    """A made-up session cookie does not authenticate (session abuse).
    Expected: 401"""
    expect_status(lambda: deps.require_scan_client(req(cookie="forged-cookie-value")), 401)


def test_cross_site_post_with_valid_cookie_is_403(db):
    """A cookie-authenticated POST from another origin is rejected (CSRF).
    Expected: 403"""
    expect_status(lambda: deps.require_scan_client(req(cookie="good-session", origin="https://evil.example")), 403)


def test_body_user_id_cannot_spoof_identity(db):
    """A user_id in the request body is ignored; the incident records the session identity.
    Expected: incident user_id = session e-mail"""
    client = deps.require_scan_client(req(cookie="good-session"))
    body = schemas.ScanRequest(prompt=f"ΑΦΜ {AFM}", user_id="ceo@corp.gr")
    routes_scan.scan(body, req(cookie="good-session"), client)
    assert db.incidents[-1]["user_id"] == "maria@corp.gr"


def test_extension_identity_and_team_are_server_side(db):
    """Extension scans are attributed to the enrolled install's team, not to a body team_label.
    Expected: incident user_id = team:Finance"""
    client = deps.require_extension(req(headers={"Authorization": db.credential()}))
    body = schemas.ShadowPromptScanRequest(prompt="γεια", provider_key="chatgpt", team_label="HR")
    out = routes_shadow.shadow_scan_prompt(body, req(), client)
    assert out["team_label"] == "Finance" and db.incidents[-1]["user_id"] == "team:Finance"


def test_session_cannot_call_extension_endpoints(db):
    """A browser session is not an extension identity.
    Expected: 401"""
    expect_status(lambda: deps.require_extension(req(cookie="good-session")), 401)


def test_revoked_install_is_401(db):
    """A revoked extension install can no longer scan.
    Expected: 401"""
    db.install["revoked_at"] = datetime.now(UTC)
    expect_status(lambda: deps.require_extension(req(headers={"Authorization": db.credential()})), 401)


def test_reused_old_credential_revokes_install(db):
    """Using a rotated-away credential revokes the install and is audited (token reuse).
    Expected: 401, install revoked, audit entry"""
    old = db.secret
    db.secret = cred.new_secret()
    db.install.update(previous_secret_hash=cred.sha256(old), secret_hash=cred.sha256(db.secret))
    header = "Bearer " + cred.format_credential(db.install["install_uid"], old)
    expect_status(lambda: deps.require_extension(req(headers={"Authorization": header})), 401)
    assert db.revoked and db.audit and db.audit[-1][1] == "INSTALL_REVOKED"


def test_user_role_cannot_reach_admin(db):
    """A signed-in non-admin user is refused by admin endpoints (privilege escalation).
    Expected: 403"""
    expect_status(lambda: deps.require_admin(req(method="GET", path="/api/admin/users", cookie="good-session"), None), 403)


def test_admin_token_is_read_only(db, monkeypatch):
    """The static ADMIN_API_TOKEN cannot create users / change policy (writes need a named admin session).
    Expected: GET allowed, POST 403"""
    monkeypatch.setenv("ADMIN_API_TOKEN", "T" * 20 + "x9Z!k" * 4)
    monkeypatch.setenv("ADMIN_API_TOKEN_EXPIRES", (__import__("datetime").date.today()
                                                   + __import__("datetime").timedelta(days=30)).isoformat())
    token = os.environ["ADMIN_API_TOKEN"]
    deps.require_admin(req(method="GET", path="/api/admin/incidents"), token)
    expect_status(lambda: deps.require_admin(req(method="POST", path="/api/admin/users"), token), 403)


def test_wrong_admin_token_is_401(db, monkeypatch):
    """A wrong admin token is rejected.
    Expected: 401"""
    monkeypatch.setenv("ADMIN_API_TOKEN", "T" * 20 + "x9Z!k" * 4)
    monkeypatch.setenv("ADMIN_API_TOKEN_EXPIRES", (__import__("datetime").date.today()
                                                   + __import__("datetime").timedelta(days=30)).isoformat())
    expect_status(lambda: deps.require_admin(req(method="GET", path="/api/admin/incidents"), "guess"), 401)


def test_admin_session_allowed(db):
    """A signed-in admin passes the admin check.
    Expected: no exception"""
    deps.require_admin(req(method="GET", path="/api/admin/users", cookie="admin-session"), None)


# ------------------------------------------------------------------ limits / fail closed
def test_oversized_prompt_is_413(db):
    """Text above the per-request scan ceiling is rejected with 413 instead of being scanned.
    Expected: 413"""
    expect_status(lambda: services.guarded_scan("a" * (limits.MAX_SCAN_REQUEST_CHARS + 1)), 413)


def test_rate_limit_returns_429(db, monkeypatch):
    """A client that floods the scanner is throttled.
    Expected: 429 with Retry-After"""
    monkeypatch.setattr(limits, "scan_rate", limits.TokenBucket(1, 60, 1))
    client = deps.require_scan_client(req(cookie="good-session"))
    routes_scan.scan(schemas.ScanRequest(prompt="γεια"), req(cookie="good-session"), client)
    e = expect_status(lambda: routes_scan.scan(schemas.ScanRequest(prompt="γεια"), req(cookie="good-session"), client), 429)
    assert "Retry-After" in e.headers


def test_scanner_busy_returns_503(db, monkeypatch):
    """When every scan slot is taken the API answers 503 (the extension then sends nothing).
    Expected: 503"""
    gate = limits.ConcurrencyGate(1, wait_seconds=0.01)
    monkeypatch.setattr(limits, "text_gate", gate)
    with gate.slot():
        expect_status(lambda: services.guarded_scan("γεια"), 503)


def test_database_down_means_no_send(db, monkeypatch):
    """If the security event cannot be logged, the scan fails (503) instead of allowing the send.
    Expected: 503"""
    def boom(*a, **k):
        raise RuntimeError("db down")
    monkeypatch.setattr(services, "save_incident", boom)
    client = deps.require_scan_client(req(cookie="good-session"))
    expect_status(lambda: routes_scan.scan(schemas.ScanRequest(prompt="γεια"), req(cookie="good-session"), client), 503)


def test_block_never_returns_forwardable_text(db):
    """A BLOCK decision returns no safe prompt and no entities to forward.
    Expected: forward_allowed False, safe_prompt None"""
    client = deps.require_scan_client(req(cookie="good-session"))
    out = routes_scan.scan(schemas.ScanRequest(prompt=f"κάρτα {CARD}"), req(cookie="good-session"), client)
    assert out["action"] == "BLOCK" and out["forward_allowed"] is False and out["safe_prompt"] is None


# ------------------------------------------------------------------ files
def file_req(data, name):
    return schemas.ShadowFileScanRequest(content_base64=base64.b64encode(data).decode(), filename=name, provider_key="chatgpt")


def test_file_with_pii_returns_text_for_pseudonymization(db):
    """A DOCX with an ΑΦΜ is not uploaded; its text and entity positions come back for pseudonymization.
    Expected: upload_original False, entities present"""
    from docx import Document
    d = Document(); d.add_paragraph(f"Πελάτης ΑΦΜ {AFM}"); b = io.BytesIO(); d.save(b)
    client = deps.require_extension(req(headers={"Authorization": db.credential()}))
    out = routes_shadow.shadow_scan_file(file_req(b.getvalue(), "a.docx"), req(), client)
    assert out["kind"] == "docx" and out["upload_original"] is False and out["entities"]
    assert db.incidents[-1]["content_type"] == "office"


def test_uninspectable_file_blocked_and_logged(db):
    """An executable disguised as a document is blocked AND recorded as an incident.
    Expected: BLOCK, UNINSPECTABLE_FILE incident"""
    client = deps.require_extension(req(headers={"Authorization": db.credential()}))
    out = routes_shadow.shadow_scan_file(file_req(b"MZ\x90\x00" + bytes(range(256)) * 4, "invoice.pdf"), req(), client)
    assert out["action"] == "BLOCK" and out["forward_allowed"] is False
    assert db.incidents[-1]["findings"][0]["type"] == "UNINSPECTABLE_FILE"


def test_image_with_card_is_blocked_not_redacted(db):
    """An image containing a card number is blocked: values cannot be removed from pixels.
    Expected: BLOCK, no text returned"""
    from dlp import file_scan
    if not file_scan.ocr_available():
        pytest.skip("tesseract not installed")
    from PIL import Image, ImageDraw, ImageFont
    img = Image.new("RGB", (1100, 220), "white")
    ImageDraw.Draw(img).text((20, 70), f"IBAN {IBAN}", fill="black", font=ImageFont.load_default(size=40))
    b = io.BytesIO(); img.save(b, "PNG")
    client = deps.require_extension(req(headers={"Authorization": db.credential()}))
    out = routes_shadow.shadow_scan_file(file_req(b.getvalue(), "s.png"), req(), client)
    assert out["action"] == "BLOCK" and out["text"] is None and out["upload_original"] is False


def test_invalid_base64_rejected(db):
    """Malformed file payloads are rejected.
    Expected: 400"""
    client = deps.require_extension(req(headers={"Authorization": db.credential()}))
    bad = schemas.ShadowFileScanRequest(content_base64="!!!!not-base64!!!!", provider_key="chatgpt")
    expect_status(lambda: routes_shadow.shadow_scan_file(bad, req(), client), 400)


# ------------------------------------------------------------------ chat gateway
def test_chat_context_split_not_leaked_to_provider(db, monkeypatch):
    """/api/chat pseudonymizes a value whose label is in another message, before calling the AI.
    Expected: provider never receives the account number"""
    sent = []
    monkeypatch.setattr(routes_scan, "ai_chat", lambda provider, model, msgs: sent.extend(msgs) or "ok")
    body = schemas.ChatRequest(messages=[{"role": "user", "content": "Ο αριθμός λογαριασμού του πελάτη είναι:"},
                                      {"role": "user", "content": "0026.0123.45"}], confirm_warning=True)
    out = routes_scan.chat(body, req(path="/api/chat", cookie="good-session"))
    assert out["status"] == "ok"
    assert all("0026.0123.45" not in m["content"] for m in sent) and sent


def test_chat_blocks_secrets_without_calling_provider(db, monkeypatch):
    """A prompt with an API key never reaches the AI provider.
    Expected: status blocked, provider not called"""
    called = []
    monkeypatch.setattr(routes_scan, "ai_chat", lambda *a: called.append(a) or "x")
    body = schemas.ChatRequest(messages=[{"role": "user", "content": "key sk-proj-abcdefghijklmnop1234567890"}])
    out = routes_scan.chat(body, req(path="/api/chat", cookie="good-session"))
    assert out["status"] == "blocked" and not called


def test_chat_requires_session(db):
    """The Secure AI Chat requires a signed-in user.
    Expected: 401"""
    expect_status(lambda: deps.require_user(req(path="/api/chat")), 401)


def test_extension_policy_is_mandatory():
    """The server policy given to every extension makes Prompt Guard mandatory and fail-closed.
    Expected: required, not user-disableable, no in-page restore"""
    p = routes_extension.EXTENSION_POLICY
    assert p["prompt_guard_required"] and not p["user_can_disable"] and p["fail_closed"] and not p["restore_in_page"]


def test_no_endpoint_returns_secrets():
    """Public configuration endpoints expose no secrets.
    Expected: no key / token / password in the responses"""
    text = repr(routes_auth.auth_config()) + repr(routes_scan.health()) + repr(routes_scan.providers())
    for word in ("GEMINI_API_KEY", "ADMIN_API_TOKEN", "POSTGRES_PASSWORD", "secret"):
        assert word not in text


# ------------------------------------------------------------------ smart BLOCK (safe rewrite)
def test_blocked_extension_prompt_offers_safe_rewrite(db):
    """A blocked prompt from the extension comes back with a re-scanned safe version, still not forwarded.
    Expected: BLOCK, forward_allowed False, safe_rewrite without the key"""
    client = deps.require_extension(req(headers={"Authorization": db.credential()}))
    body = schemas.ShadowPromptScanRequest(prompt="Γιατί αποτυγχάνει με key sk-proj-abcdefghijklmnop1234567890;", provider_key="chatgpt")
    out = routes_shadow.shadow_scan_prompt(body, req(), client)
    assert out["action"] == "BLOCK" and out["forward_allowed"] is False
    assert out["safe_rewrite"] and "sk-proj" not in out["safe_rewrite"]["text"]


def test_allowed_prompt_has_no_safe_rewrite(db):
    """Only BLOCK decisions carry a safe rewrite.
    Expected: safe_rewrite None"""
    client = deps.require_scan_client(req(cookie="good-session"))
    assert routes_scan.scan(schemas.ScanRequest(prompt="γεια σου"), req(cookie="good-session"), client)["safe_rewrite"] is None


def test_safe_rewrite_is_not_logged(db, caplog):
    """The security log records only that an offer was made, never the rewritten text.
    Expected: no prompt text in logs"""
    import logging
    caplog.set_level(logging.INFO, logger="nexguard.security")
    client = deps.require_scan_client(req(cookie="good-session"))
    routes_scan.scan(schemas.ScanRequest(prompt="ερώτηση για το key sk-proj-abcdefghijklmnop1234567890"), req(cookie="good-session"), client)
    assert "ερώτηση" not in caplog.text and "sk-proj" not in caplog.text and '"safe_rewrite": true' in caplog.text


def test_chat_blocked_offers_rewrite_of_last_message(db, monkeypatch):
    """/api/chat: a blocked last message gets a safe version; the provider is never called.
    Expected: status blocked, rewrite without the key, AI not called"""
    called = []
    monkeypatch.setattr(routes_scan, "ai_chat", lambda *a: called.append(a) or "x")
    body = schemas.ChatRequest(messages=[{"role": "user", "content": "Γεια"},
                                      {"role": "user", "content": "Δες το key sk-proj-abcdefghijklmnop1234567890"}])
    out = routes_scan.chat(body, req(path="/api/chat", cookie="good-session"))
    assert out["status"] == "blocked" and not called
    assert out["safe_rewrite"]["text"] == "Δες το key [REMOVED_API_SECRET]"


def test_chat_no_rewrite_when_secret_is_in_earlier_message(db, monkeypatch):
    """If the blocked value is in an earlier (non-editable) message, no rewrite is offered.
    Expected: safe_rewrite None"""
    monkeypatch.setattr(routes_scan, "ai_chat", lambda *a: "x")
    body = schemas.ChatRequest(messages=[{"role": "user", "content": "key sk-proj-abcdefghijklmnop1234567890"},
                                      {"role": "user", "content": "τι λες;"}])
    assert routes_scan.chat(body, req(path="/api/chat", cookie="good-session"))["safe_rewrite"] is None


def test_oversized_file_rejected_before_decoding(db, monkeypatch):
    """An over-limit file is refused from its encoded length, before any decoding/allocation.
    Expected: 413 and base64 decoder never called"""
    import base64 as b64mod
    calls = []
    monkeypatch.setattr(routes_shadow.base64, "b64decode", lambda *a, **k: calls.append(1) or b64mod.b64decode(*a, **k))
    client = deps.require_extension(req(headers={"Authorization": db.credential()}))
    big = schemas.ShadowFileScanRequest.model_construct(content_base64="A" * ((file_scan.MAX_FILE_BYTES * 4) // 3 + 8),
                                                     filename="a.txt", provider_key="chatgpt",
                                                     confirm_warning=False, warn_incident_id=None)
    expect_status(lambda: routes_shadow.shadow_scan_file(big, req(), client), 413)
    assert calls == []


@pytest.mark.parametrize("case", [{"p": p, "desc": p} for p in ("copilot", "perplexity", "deepseek", "mistral")])
def test_additional_ai_sites_are_guarded(db, case):
    """Prompts from the newly covered AI sites are scanned and audited like the others.
    Expected: BLOCK for a key, incident recorded with that provider"""
    client = deps.require_extension(req(headers={"Authorization": db.credential()}))
    body = schemas.ShadowPromptScanRequest(prompt="key sk-proj-abcdefghijklmnop1234567890", provider_key=case["p"])
    out = routes_shadow.shadow_scan_prompt(body, req(), client)
    assert out["action"] == "BLOCK" and db.incidents[-1]["tool_name"] == case["p"]


def test_cookie_secure_when_public_url_is_https(db, monkeypatch):
    """Behind a TLS-terminating proxy the session cookie is still Secure.
    Expected: Secure flag set"""
    from starlette.responses import JSONResponse
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://nexguard.example.com")
    resp = routes_auth.with_session(JSONResponse({}), req(path="/api/auth/login"), "tok", 3600)
    assert "secure" in resp.headers.get("set-cookie", "").lower()
