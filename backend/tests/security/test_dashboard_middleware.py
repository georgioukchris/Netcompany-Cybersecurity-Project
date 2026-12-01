"""Dashboard middlewares in main.py decide on the ROUTED path (scope["path"]), never on request.url.

Audit finding WEB-01 (docs/security/AUDIT_2026-12.md): Starlette < 1.0.1 rebuilt request.url from an
unvalidated Host header (CVE-2026-48710 "BadHost"; also CVE-2026-54282 < 1.3.0). TrustedHostMiddleware
compares only the part before ":", so "Host: localhost:8000/x?" passed it, request.url.path became "/x"
while the router still served /admin/: the sign-in redirect and the CSP were skipped. requirements.txt
now excludes those versions; these tests make the middlewares independent of URL reconstruction."""
import asyncio
import os

import pytest
from starlette.datastructures import URL, Headers
from starlette.responses import Response

from security import fastapi_shim

fastapi_shim.install()
os.environ.setdefault("DATABASE_URL", "postgresql://unused")
import main  # noqa: E402


class PoisonedRequest:
    """What a vulnerable Starlette produced: the router serves scope["path"], request.url says otherwise."""
    def __init__(self, routed: str, poisoned: str):
        self.scope = {"type": "http", "path": routed}
        self.url = URL(f"http://localhost:8000{poisoned}")
        self.headers = Headers({"host": "localhost:8000" + poisoned})
        self.cookies = {}
        self.method = "GET"


def run(middleware, request):
    async def call_next(_):
        return Response("dashboard html", media_type="text/html")
    return asyncio.run(middleware(request, call_next))


@pytest.mark.parametrize("case", [
    {"routed": "/admin/", "poisoned": "/x", "desc": "admin console"},
    {"routed": "/app/", "poisoned": "/x", "desc": "user dashboard"},
])
def test_sign_in_redirect_uses_the_routed_path(monkeypatch, case):
    """Expected: a visitor without a session is sent to /login, whatever request.url claims"""
    monkeypatch.setattr(main, "session_user_from", lambda request: None)
    out = run(main.require_login_for_dashboards, PoisonedRequest(case["routed"], case["poisoned"]))
    assert out.status_code == 303 and out.headers["location"].startswith("/login/")


def test_csp_uses_the_routed_path():
    """Expected: the dashboard HTML gets the CSP even if request.url pretends to be an /api path"""
    out = run(main.security_headers, PoisonedRequest("/admin/", "/api/x"))
    assert out.headers["content-security-policy"] == main.DASHBOARD_CSP
