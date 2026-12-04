"""The browser tests answer /api/* with FakeApi fixtures. This test keeps those fixtures honest:
for each endpoint the pages use, the fixture has the same fields as the real handler's answer
(the real handler runs with its database calls replaced by data in the real column shape).
When an API response changes, this fails until FakeApi follows, so the browser tests keep
testing the pages against what the server really sends."""
import os


from security import fastapi_shim

fastapi_shim.install()
os.environ.setdefault("DATABASE_URL", "postgresql://unused")

from ai import gateway  # noqa: E402
from api import routes_admin, routes_alerts, routes_account, routes_honeytokens, routes_redirect, routes_scan  # noqa: E402
from security.test_api_endpoints import req  # noqa: E402

from .test_frontend_browser import FakeApi, incident  # noqa: E402
from security.helpers import each  # noqa: E402

NOW = "2026-11-30T10:00:00+00:00"


def fake(path, method="GET"):
    status, body = FakeApi().answer(method, path, None)
    assert status == 200, path
    return body


def keys(d):
    return set(d) if isinstance(d, dict) else set()


def test_incident_queue_contract(monkeypatch):
    row = {k: v for k, v in incident(1).items() if k not in ("categories", "primary_category")}
    stats = {"open": 1, "acknowledged": 0, "investigating": 0, "resolved": 0, "active_critical": 1,
             "mttr_seconds": None, "latest_id": 1, "providers": ["chatgpt"]}
    monkeypatch.setattr(routes_admin, "search_incidents", lambda f, limit, offset, triage: ([row], 1))
    monkeypatch.setattr(routes_admin, "incident_stats", lambda: stats)
    real, mock = routes_admin.admin_incidents(req(method="GET"), status="ACTIVE"), fake("/api/admin/incidents?status=ACTIVE")
    assert keys(real) == keys(mock)
    assert keys(real["stats"]) == keys(mock["stats"])
    assert keys(real["incidents"][0]) <= keys(mock["incidents"][0]) | {"resolution_category", "resolution_note"}


def test_account_and_alert_contracts(monkeypatch):
    from identity import mfa
    monkeypatch.setattr(routes_account, "session_user_from", lambda r: {"id": 1, "email": "a@x.gr", "role": "admin"})
    monkeypatch.setattr(mfa, "status", lambda uid: {"enabled": True, "recovery_codes_left": 8})
    assert keys(routes_account.mfa_status(req(method="GET"))) == keys(fake("/api/auth/mfa"))
    assert keys(routes_alerts.alert_status()) == keys(fake("/api/admin/alerts"))
    real_ch = routes_alerts.alert_status()["channels"][0]
    assert keys(real_ch) == keys(fake("/api/admin/alerts")["channels"][0])


def test_user_dashboard_contracts():
    assert keys(routes_scan.user_policy()) == keys(fake("/api/policy"))
    assert keys(routes_scan.user_policy()["rows"][0]) >= keys(fake("/api/policy")["rows"][0])
    real = routes_scan.providers()["providers"]
    mock = fake("/api/providers")["providers"]
    assert keys(next(iter(real.values()))) == keys(next(iter(mock.values())))
    assert gateway.supported()


def test_innovation_contracts(monkeypatch):
    from dlp import handoffs
    from dlp import honeytokens
    monkeypatch.setattr(handoffs, "summary", lambda days: {"created": 1, "redeemed": 1, "unapproved_visits": 2,
                                                           "by_provider": [], "by_team": []})
    assert keys(routes_redirect.safe_redirect_summary(days=7)) == keys(fake("/api/admin/safe-redirect"))
    token = {"id": 4, "token_type": "IBAN", "label": "x", "value_hint": "…1", "created_by": "a", "created_at": NOW,
             "revoked_at": None, "hits": 1, "last_hit_at": NOW}
    hit = {"id": 1, "honeytoken_id": 4, "label": "x", "token_type": "IBAN", "incident_id": 1, "provider": "chatgpt",
           "source": "team:F", "observed_at": NOW}
    monkeypatch.setattr(honeytokens, "list_tokens", lambda: [token])
    monkeypatch.setattr(honeytokens, "recent_hits", lambda n: [hit])
    real, mock = routes_honeytokens.list_honeytokens(), fake("/api/admin/honeytokens")
    assert keys(real) == keys(mock)
    assert keys(real["honeytokens"][0]) == keys(mock["honeytokens"][0])
    assert keys(real["hits"][0]) == keys(mock["hits"][0])


def test_public_config_contract():
    from api import routes_public
    assert keys(routes_public.public_config()) == keys(fake("/api/public/config"))


def test_every_contracted_endpoint_has_a_fixture():
    def check(path):
        assert fake(path)
    each(["/api/public/config", "/api/admin/incidents", "/api/admin/alerts", "/api/auth/mfa", "/api/policy",
                                      "/api/providers", "/api/admin/safe-redirect", "/api/admin/honeytokens"], check)
