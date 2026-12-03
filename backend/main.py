"""NexGuard backend: builds the FastAPI app.

The endpoints live in api/ (one router per area). This file only wires the application:
lifespan (config check + database), error handlers, middlewares, routers and static pages.
"""
from core import runtime_secrets  # noqa: F401 - FIRST: NAME_FILE secrets (bootstrap volume) -> environment on import
import asyncio
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote

import psycopg
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from identity import auth
from identity import mfa
from core import config_check
from core import limits
from core import retention
from observability import security_log
from identity import signing
from core import state
from api import compliance as compliance_api
from compliance import store as compliance_store
from api import (
    routes_admin,
    routes_alerts,
    routes_auth,
    routes_downloads,
    routes_extension,
    routes_honeytokens,
    routes_policy,
    routes_metrics,
    routes_public,
    routes_account,
    routes_redirect,
    routes_scan,
    routes_shadow,
    routes_users,
)
from api.deps import session_user_from
from api.settings import DEBUG, HSTS_VALUE, HTTPS
from core.database import close_pool, init_db
from version import __version__

logger = logging.getLogger("ai_shield")
logging.basicConfig(level=logging.INFO, format="%(levelname)s:%(name)s: %(message)s")

_schema = {"ready": False}


def prepare_database(attempts: int = 1) -> bool:
    """Schema upgrade + first accounts. On failure the next request that hits the database retries."""
    try:
        init_db(attempts=attempts)
        auth.bootstrap_users()
        if (n := compliance_store.bootstrap_default_admins()):
            logger.info("Compliance Center: %s platform admin(s) made Compliance Administrator of the default tenant.", n)
        if (n := mfa.reencrypt_all()):
            logger.info("Encrypted %s stored MFA secret(s) with the current DATA_ENCRYPTION_KEY.", n)
        _schema["ready"] = True
        logger.info("Database ready.")
    except psycopg.OperationalError as exc:
        logger.error("DATABASE CONNECTION FAILED: %s. Check that the db and migrate containers ran "
                     "(docker compose ps / logs migrate) and that APP_DB_PASSWORD in .env is the one the "
                     "migrate service set (it runs on every 'docker compose up').",
                     str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__)
    except Exception:  # start anyway: /health/ready and every DB route answer 503 until fixed
        logger.exception("Database schema init failed")
    return _schema["ready"]


@asynccontextmanager
async def lifespan(_: FastAPI):
    # Secure defaults: refuse to start with placeholder / weak secrets.
    config_check.enforce()
    if not signing.enabled():
        logger.warning("SIGNING_KEY is not set: scan verdicts and the extension policy are NOT signed. "
                       "`docker compose up` generates one; set it in .env for other deployments.")
    if security_log.configure_forwarding():
        logger.info("Security events are also forwarded to the SIEM (SECURITY_LOG_SYSLOG).")
    await run_in_threadpool(prepare_database, 15)   # up to ~30 s while PostgreSQL starts
    purger = asyncio.create_task(retention.run_daily())   # data retention: now, then daily
    store = state.get_store()
    if isinstance(store, state.PostgresStore):
        store.start()                                      # durable outbox worker (alerts) + housekeeping
        logger.info("Shared state in PostgreSQL (STATE_BACKEND=postgres): several workers are supported.")
    try:
        yield
    finally:
        purger.cancel()
        if isinstance(store, state.PostgresStore):
            store.stop()
        await run_in_threadpool(close_pool)

_DEBUG = DEBUG
app = FastAPI(title="NexGuard API", version=__version__,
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
    """/app (users), /admin (admins) and /compliance (members, checked again by every API call) are served
    only to a signed-in session; others go to /login."""
    path = request.url.path
    if _is_page(path, "/app") or _is_page(path, "/admin") or _is_page(path, "/compliance"):
        user = await run_in_threadpool(session_user_from, request)
        if user is None:
            return RedirectResponse(f"/login/?next={quote(path if path.endswith('/') else path + '/')}", status_code=303)
        if _is_page(path, "/admin") and user["role"] != "admin":
            return RedirectResponse("/app/?denied=admin", status_code=303)
    return await call_next(request)


# Content-Security-Policy for the dashboards. Every script and stylesheet is an external file
# served by this backend (no inline <script>/<style>, no style= or on*= attributes, no eval),
# so script-src and style-src are 'self' only; chart colours use CSS classes and sizes are set
# through the CSSOM. Fonts are bundled locally: no third-party origin is allowed anywhere.
# backend/tests/security/test_frontend_static.py fails if inline styles or scripts come back.
DASHBOARD_CSP = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "font-src 'self'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    # Only the html`` / setHtml() path of /assets/app.js may write markup (Trusted Types policy "nexguard-html");
    # any other string -> innerHTML assignment is refused by the browser.
    "require-trusted-types-for 'script'",
    "trusted-types nexguard-html",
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
    if HTTPS or request.url.scheme == "https":
        h.setdefault("Strict-Transport-Security", HSTS_VALUE)
    if not request.url.path.startswith(("/api", "/downloads", "/health", "/.well-known")):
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

# Routers (same paths, dependencies and handlers as before the split).
for _router_module in (routes_scan, routes_admin, routes_shadow, routes_extension, routes_downloads,
                       routes_auth, routes_users, routes_redirect, routes_honeytokens, routes_alerts, routes_account,
                       routes_public, routes_policy, routes_metrics, compliance_api):
    app.include_router(_router_module.router)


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
                               ("/compliance", "compliance-center"),
                               ("/login", "login"), ("/assets", "shared"), ("/", "website")):
        if (FRONTEND_DIR / folder).is_dir():
            app.mount(mount_path, StaticFiles(directory=FRONTEND_DIR / folder, html=True), name=folder)
