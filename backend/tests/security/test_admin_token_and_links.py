"""The read-only automation token must expire and is logged on every use; e-mailed links need a
configured public address."""
import os
from datetime import timedelta


from security import fastapi_shim

fastapi_shim.install()
os.environ.setdefault("DATABASE_URL", "postgresql://unused")
from core import config_check  # noqa: E402
from api import deps  # noqa: E402
from security.test_api_endpoints import expect_status, req  # noqa: E402
from security.helpers import each  # noqa: E402

TOKEN = "Tk9" + "a1B2c3D4e5F6g7H8i9J0kLmNoPqRsTuV"
BASE = {"POSTGRES_PASSWORD": "Xk3vR9pLm2QwT7zN8bYc4HdJ6sF1aE5u", "DATA_ENCRYPTION_KEY": "Pq7wR2nX9vL4mK8tY3bZ6cH1dJ5sF0aG"}


def test_admin_token_needs_a_short_expiry():
    def check(case):
        env = {**BASE, "ADMIN_API_TOKEN": TOKEN}
        if case["expires"] is not None:
            env["ADMIN_API_TOKEN_EXPIRES"] = case["expires"]
        problems = config_check.validate_environment(env)
        assert (not any("ADMIN_API_TOKEN" in p for p in problems)) == case["ok"], problems
    each([
        {"expires": None, "ok": False, "desc": "no expiry"},
        {"expires": "not-a-date", "ok": False, "desc": "unreadable"},
        {"expires": (config_check.today_utc() + timedelta(days=200)).isoformat(), "ok": False, "desc": "more than 90 days"},
        {"expires": (config_check.today_utc() + timedelta(days=60)).isoformat(), "ok": True, "desc": "60 days"},
        {"expires": (config_check.today_utc() - timedelta(days=1)).isoformat(), "ok": True, "desc": "expired: starts, token refused"},
    ], check)


def test_expired_token_is_refused_and_valid_use_is_logged(monkeypatch, caplog):
    """Expected: valid -> accepted and an admin_token_used event; expired -> 401"""
    import logging
    caplog.set_level(logging.INFO)
    monkeypatch.setenv("ADMIN_API_TOKEN", TOKEN)
    monkeypatch.setenv("ADMIN_API_TOKEN_EXPIRES", (config_check.today_utc() + timedelta(days=10)).isoformat())
    deps.require_admin(req(method="GET", path="/api/admin/incidents", headers={"x-admin-token": TOKEN}), TOKEN)
    assert "admin_token_used" in caplog.text and "/api/admin/incidents" in caplog.text and TOKEN not in caplog.text
    monkeypatch.setenv("ADMIN_API_TOKEN_EXPIRES", (config_check.today_utc() - timedelta(days=1)).isoformat())
    expect_status(lambda: deps.require_admin(req(method="GET", headers={"x-admin-token": TOKEN}), TOKEN), 401)


def test_emailed_links_need_the_public_address():
    def check(case):
        problems = config_check.validate_environment({**BASE, **case["env"]})
        assert (not any("PUBLIC_BASE_URL" in p for p in problems)) == case["ok"], problems
    each([
        {"env": {"SMTP_HOST": "smtp.company.gr"}, "ok": False, "desc": "SMTP without public address"},
        {"env": {"SMTP_HOST": "smtp.company.gr", "PUBLIC_BASE_URL": "https://nexguard.company.gr"}, "ok": True, "desc": "https"},
        {"env": {"SMTP_HOST": "smtp.company.gr", "PUBLIC_BASE_URL": "http://localhost:8000"}, "ok": True, "desc": "local"},
        {"env": {}, "ok": True, "desc": "no SMTP: links are shown to the admin instead"},
    ], check)
