"""Shared fixtures for the PostgreSQL integration tests (CI starts a database service).

real_database  the database at AI_SHIELD_TEST_DATABASE_URL, schema applied, for one test module
api            the real FastAPI app over HTTP on that database, with helpers to sign in
A new integration module only asks for these fixtures; it needs no set-up of its own."""
import os

import pytest

from integration.helpers import STRONG_PASSWORD, unique_email

URL = os.getenv("AI_SHIELD_TEST_DATABASE_URL")


@pytest.fixture(scope="module")
def real_database():
    if not URL:
        pytest.skip("AI_SHIELD_TEST_DATABASE_URL not set (no test database)")
    pytest.importorskip("psycopg")
    pytest.importorskip("psycopg_pool")
    from core import database
    old = database.DATABASE_URL
    database.close_pool()
    database.DATABASE_URL = URL
    database.init_db(attempts=10)
    yield database
    database.close_pool()
    database.DATABASE_URL = old


class Api:
    """The app over HTTP (TestClient). Same-origin headers like a browser on this site."""

    def __init__(self, client):
        self.client = client

    def __getattr__(self, method):                      # api.get / api.post / ... with same-origin
        call = getattr(self.client, method)
        return lambda path, **kw: call(path, headers={"origin": "http://localhost", **kw.pop("headers", {})}, **kw)

    def new_user(self, role: str = "user", password: str | None = STRONG_PASSWORD, email: str | None = None) -> dict:
        from identity import auth
        return auth.create_user(email or unique_email(role), role.title(), role, password)

    def sign_in(self, email: str, password: str = STRONG_PASSWORD):
        """A new client signed in as this account (its own cookie jar)."""
        from fastapi.testclient import TestClient
        import main
        other = Api(TestClient(main.app, base_url="http://localhost", raise_server_exceptions=False))
        r = other.post("/api/auth/login", json={"email": email, "password": password})
        assert r.status_code == 200, r.text
        return other

    def admin(self):
        """A signed-in admin (ADMIN_MFA=optional in these tests; MFA has its own tests)."""
        return self.sign_in(self.new_user("admin")["email"])


@pytest.fixture
def api(real_database, monkeypatch):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from identity import auth
    import main
    monkeypatch.setenv("ADMIN_MFA", "optional")
    monkeypatch.delenv("SMTP_HOST", raising=False)
    for name in ("login_by_pair", "login_by_email", "login_by_ip", "reset_by_email", "reset_by_ip"):
        old = getattr(auth, name)
        monkeypatch.setattr(auth, name, auth.RateLimiter(old.limit, old.window))   # fresh counters per test
    main._schema["ready"] = True
    # raise_server_exceptions=False: the app's own error handlers answer, as in production.
    return Api(TestClient(main.app, base_url="http://localhost", raise_server_exceptions=False))
