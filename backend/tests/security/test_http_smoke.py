"""End-to-end HTTP checks through the real FastAPI stack (middlewares, routing, dependencies).
Skipped where FastAPI / httpx are not installed (offline sandbox); they run in CI.
No database is needed: every request here is rejected or answered before any query."""
import os

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
os.environ.setdefault("DATABASE_URL", "postgresql://unused")
from fastapi.testclient import TestClient

import main
from security.helpers import each

# No "with": the lifespan (config check + database) is not run.
client = TestClient(main.app, base_url="http://localhost")


def test_health_and_security_headers():
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"


def test_unauthenticated_requests_are_rejected():
    def check(method, path, body):
        r = getattr(client, method)(path, **({"json": body} if body is not None else {}))
        assert r.status_code == 401
    each([
        ("post", "/api/scan", {"prompt": "γεια"}),
        ("post", "/api/shadow/scan-prompt", {"prompt": "γεια", "provider_key": "chatgpt"}),
        ("get", "/api/shadow/policy", None),
        ("get", "/api/policy", None),
        ("get", "/api/admin/incidents", None),
        ("get", "/api/admin/users", None),
        ("post", "/api/chat", {"messages": [{"role": "user", "content": "γεια"}]}),
    ], check)


def test_unknown_host_is_rejected():
    assert TestClient(main.app, base_url="http://evil.example").get("/health").status_code == 400


def test_dashboards_redirect_to_login():
    r = client.get("/admin/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/login/")


def test_api_docs_hidden_outside_debug():
    if os.getenv("DEBUG", "false").lower() != "true":
        assert client.get("/docs").status_code == 404


def test_hsts_only_on_https_deployments(monkeypatch):
    """Strict-Transport-Security is sent when the deployment is HTTPS, never on plain HTTP.
    Expected: absent by default, present with HTTPS"""
    assert "strict-transport-security" not in client.get("/health").headers
    monkeypatch.setattr(main, "HTTPS", True)
    assert client.get("/health").headers["strict-transport-security"].startswith("max-age=31536000")


def test_readiness_endpoint_is_public_and_short():
    r = client.get("/health/ready")
    assert r.status_code in (200, 503) and set(r.json()) <= {"status", "service", "version", "detail"}


def test_unknown_address_gets_the_404_page():
    """Any unknown address shows the site's own 404 page (with the page CSP), not a bare JSON error.
    Expected: 404, the not-found page, a Content-Security-Policy"""
    r = client.get("/no-such-page/here")
    assert r.status_code == 404 and "site.notfound.heading" in r.text
    assert "content-security-policy" in r.headers


def test_security_txt_is_served_when_configured(monkeypatch):
    assert client.get("/.well-known/security.txt").status_code == 404
    monkeypatch.setenv("SECURITY_CONTACT", "security@company.gr")
    r = client.get("/.well-known/security.txt")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    assert "Contact: mailto:security@company.gr" in r.text
