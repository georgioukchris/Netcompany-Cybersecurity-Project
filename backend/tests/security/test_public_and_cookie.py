"""Public endpoints (contact address, security.txt) and the __Host- session cookie."""
import os

import pytest

from security import fastapi_shim

fastapi_shim.install()
os.environ.setdefault("DATABASE_URL", "postgresql://unused")
from identity import auth  # noqa: E402
from api import routes_auth, routes_public  # noqa: E402
from security.test_api_endpoints import expect_status, req  # noqa: E402


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for k in ("CONTACT_EMAIL", "SECURITY_CONTACT", "PUBLIC_BASE_URL"):
        monkeypatch.delenv(k, raising=False)


def test_contact_address_comes_from_the_deployment(monkeypatch):
    assert routes_public.public_config() == {"contact_email": None}
    monkeypatch.setenv("CONTACT_EMAIL", "sales@company.gr")
    assert routes_public.public_config() == {"contact_email": "sales@company.gr"}
    monkeypatch.setenv("CONTACT_EMAIL", "not an address")
    assert routes_public.public_config() == {"contact_email": None}


def test_security_txt_follows_rfc_9116(monkeypatch):
    """Contact + Expires (in the future, < 1 year) + Canonical on HTTPS; 404 without a contact.
    Expected: as asserted"""
    expect_status(routes_public.security_txt, 404)
    monkeypatch.setenv("SECURITY_CONTACT", "security@company.gr")
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://nexguard.company.gr/")
    text = routes_public.security_txt().body.decode()
    assert "Contact: mailto:security@company.gr" in text and "Expires: 20" in text
    assert "Canonical: https://nexguard.company.gr/.well-known/security.txt" in text


def test_host_prefixed_cookie_is_always_secure(monkeypatch):
    """__Host- cookies are refused by browsers without Secure / with a Domain.
    Expected: Set-Cookie has the prefix, Secure, Path=/ and no Domain"""
    from fastapi.responses import JSONResponse
    monkeypatch.setattr(auth, "SESSION_COOKIE", "__Host-ng_session")
    header = routes_auth.with_session(JSONResponse({}), req(path="/api/auth/login"), "tok", 3600).headers["set-cookie"]
    assert header.startswith("__Host-ng_session=tok") and "secure" in header.lower()
    assert "path=/" in header.lower() and "domain" not in header.lower()


def test_plain_http_keeps_the_old_name(monkeypatch):
    from fastapi.responses import JSONResponse
    monkeypatch.setattr(auth, "SESSION_COOKIE", "ng_session")
    header = routes_auth.with_session(JSONResponse({}), req(path="/api/auth/login"), "tok", 3600).headers["set-cookie"]
    assert header.startswith("ng_session=tok")
