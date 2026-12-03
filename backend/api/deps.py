"""FastAPI dependencies: admin / user / extension authentication, CSRF origin check, rate limits."""
import logging
import os
import secrets
from urllib.parse import urlsplit

from fastapi import Header, HTTPException, Request

from identity import access
from core import config_check
from identity import auth
from identity import installs
from core import limits
from observability import security_log

logger = logging.getLogger("ai_shield")


def same_secret(given: str, expected: str) -> bool:
    """Constant-time comparison that also accepts non-ASCII input (str compare_digest raises TypeError)."""
    return secrets.compare_digest(str(given).encode("utf-8"), str(expected).encode("utf-8"))


def verify_admin(token: str | None, request: Request | None = None):
    expected = os.getenv("ADMIN_API_TOKEN", "")
    if not expected or not token:
        raise HTTPException(status_code=401, detail="Admin authentication required")
    if not same_secret(token, expected):
        raise HTTPException(status_code=401, detail="Invalid admin token")
    expires = config_check.admin_token_expiry()
    if expires is None or config_check.today_utc() > expires:
        security_log.event("admin_token_expired", expires=str(expires))
        raise HTTPException(status_code=401, detail="Το ADMIN_API_TOKEN έχει λήξει. Όρισε νέο token και ADMIN_API_TOKEN_EXPIRES.")
    # Every use is on record (the token has no personal identity and no MFA).
    security_log.event("admin_token_used", path=request.url.path if request else None,
                       ip=client_ip(request) if request else None)


def session_user_from(request: Request) -> dict | None:
    try:
        return auth.session_user(request.cookies.get(auth.SESSION_COOKIE))
    except Exception:  # fail closed: a broken lookup means not signed in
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
        verify_admin(x_admin_token, request)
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


def require_extension(request: Request) -> access.InstallClient:
    """Enrolled browser-extension install only (per-install, revocable credential)."""
    client = scan_client(request, allow_session=False)
    if not isinstance(client, access.InstallClient):     # defence in depth: never a session here
        raise HTTPException(status_code=401, detail="Απαιτούνται έγκυρα credentials του extension (enrolment).")
    try:
        installs.touch_install(client.install_id, guard_state="on", version=request.headers.get("x-extension-version"))
    except Exception:  # the heartbeat is bookkeeping; it never fails a scan
        logger.exception("Could not update install heartbeat")
    return client


def enforce_rate(bucket: limits.TokenBucket, client: access.Client, request: Request) -> None:
    if not bucket.allow(client.key):
        security_log.event("rate_limited", path=request.url.path, client=client.audit_id)
        raise HTTPException(status_code=429, detail="Πάρα πολλά αιτήματα. Δοκίμασε ξανά σε λίγο.",
                            headers={"Retry-After": str(bucket.retry_after(client.key))})


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def base_url(request: Request) -> str:
    return (os.getenv("PUBLIC_BASE_URL") or str(request.base_url)).rstrip("/")


def admin_actor(request: Request) -> tuple[str, int | None]:
    """Who is acting: the signed-in admin (email, id), or the API token."""
    user = session_user_from(request) if not request.headers.get("x-admin-token") else None
    return (user["email"], user["id"]) if user else ("API token", None)
