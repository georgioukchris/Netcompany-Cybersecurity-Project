# ruff: noqa: F811  (pytest fixture "db" imported from test_api_endpoints)
"""Real-time alerts (alerts.py): what triggers them, what they contain (metadata only),
delivery through a real local webhook, dedup / hourly cap, failure isolation, configuration."""
import http.server
import json
import threading

import pytest

from security.test_api_endpoints import db, req  # noqa: F401
from observability import alerts
from core import config_check
from dlp import honeytokens
from api import routes_alerts, services
from security.helpers import AFM, CARD, OPENAI, each


@pytest.fixture
def fresh(monkeypatch):
    monkeypatch.setattr(alerts, "RETRY_WAITS_S", ())          # no real waiting in tests
    monkeypatch.setattr(alerts, "_recent", {})
    monkeypatch.setattr(alerts, "_sent_times", [])
    for k in ("ALERT_WEBHOOK_URL", "ALERT_EMAILS", "ALERT_EVENTS", "ALERT_DEDUP_SECONDS", "ALERT_MAX_PER_HOUR"):
        monkeypatch.delenv(k, raising=False)


@pytest.fixture
def webhook(monkeypatch, fresh):
    """A real HTTP endpoint on 127.0.0.1 that records what it receives."""
    received, done = [], threading.Event()

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200); self.end_headers(); done.set()

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("ALERT_WEBHOOK_URL", f"http://127.0.0.1:{srv.server_address[1]}/hook")
    yield received, done
    srv.shutdown()


def test_alert_reaches_a_real_webhook_with_metadata_only(webhook):
    """The webhook gets the event, incident, service and types, and a Slack/Teams-ready `text`.
    Expected: delivered; no value, prompt or extra field"""
    received, done = webhook
    assert alerts.notify("critical_incident", incident_id=7, provider="chatgpt", source="team:Finance",
                         risk="CRITICAL", action="BLOCK", finding_types=["CREDIT_CARD"], prompt=f"κάρτα {CARD}")
    assert done.wait(5)
    body = received[0]
    assert body["event"] == "critical_incident" and body["incident_id"] == 7 and body["finding_types"] == ["CREDIT_CARD"]
    assert "#7" in body["text"] and "chatgpt" in body["text"]
    assert CARD not in json.dumps(body) and "prompt" not in body


def test_duplicates_and_floods_are_suppressed(webhook, monkeypatch):
    """Same (event, key) once per dedup window; at most ALERT_MAX_PER_HOUR in total.
    Expected: second identical alert dropped; cap respected"""
    assert alerts.notify("honeytoken_hit", key="4", incident_id=1)
    assert not alerts.notify("honeytoken_hit", key="4", incident_id=2)
    monkeypatch.setenv("ALERT_MAX_PER_HOUR", "3")
    results = [alerts.notify("critical_incident", incident_id=i) for i in range(10, 20)]
    assert results.count(True) == 2           # 1 honeytoken + 2 critical = 3 per hour


def test_nothing_is_queued_without_a_channel_or_for_disabled_events(fresh, monkeypatch):
    assert not alerts.notify("critical_incident", incident_id=1)
    monkeypatch.setenv("ALERT_WEBHOOK_URL", "https://hooks.example.com/x")
    monkeypatch.setenv("ALERT_EVENTS", "honeytoken_hit")
    assert not alerts.notify("critical_incident", incident_id=1)
    assert not alerts.notify("made_up_event", incident_id=1)


def test_a_failing_channel_never_raises(fresh, monkeypatch, caplog):
    """A broken webhook is logged; the next channel still runs; the caller is unaffected.
    Expected: no exception, warning logged, e-mail channel called"""
    sent = []

    class Broken:
        name = "broken"
        def configured(self): return True
        def send(self, alert): raise OSError("down")

    class Ok:
        name = "ok"
        def configured(self): return True
        def send(self, alert): sent.append(alert)
    monkeypatch.setattr(alerts, "CHANNELS", [Broken(), Ok()])
    monkeypatch.setattr(alerts, "RETRY_WAITS_S", (2, 10, 30))
    monkeypatch.setattr(alerts.time, "sleep", lambda s: None)
    alerts._deliver("critical_incident", {"incident_id": 3})
    assert sent and "Alert via broken failed after 4 attempts" in caplog.text


def test_a_channel_that_recovers_gets_the_alert(fresh, monkeypatch):
    """A webhook that is briefly down receives the alert on a later try.
    Expected: delivered on the 3rd attempt after waiting 2 s and 10 s"""
    tries, waits = [], []

    class Flaky:
        name = "flaky"
        def configured(self): return True
        def send(self, alert):
            tries.append(1)
            if len(tries) < 3:
                raise OSError("503")
    monkeypatch.setattr(alerts, "CHANNELS", [Flaky()])
    monkeypatch.setattr(alerts, "RETRY_WAITS_S", (2, 10, 30))
    monkeypatch.setattr(alerts.time, "sleep", waits.append)
    alerts._deliver("critical_incident", {"incident_id": 4})
    assert len(tries) == 3 and waits == [2, 10]


def test_webhook_url_is_validated_at_startup():
    """A webhook must be https (http only to this host); otherwise the server does not start.
    Expected: config problem only for unsafe URLs"""
    def check(case):
        problems = config_check.validate_environment({"POSTGRES_PASSWORD": "Zq8!" * 10, "ALERT_WEBHOOK_URL": case["url"]})
        assert (not any("ALERT_WEBHOOK_URL" in p for p in problems)) == case["ok"]
    each([
        {"url": "http://hooks.example.com/x", "ok": False, "desc": "plain http to a remote host"},
        {"url": "ftp://hooks.example.com/x", "ok": False, "desc": "other scheme"},
        {"url": "https:///nohost", "ok": False, "desc": "no host"},
        {"url": "https://hooks.example.com/x", "ok": True, "desc": "https"},
        {"url": "http://localhost:9000/x", "ok": True, "desc": "http to localhost"},
    ], check)


def test_webhook_redirects_are_not_followed():
    assert alerts._NoRedirect().redirect_request(None, None, 302, "x", {}, "https://evil.example") is None


def test_scans_trigger_the_right_alerts(db, monkeypatch):
    """A CRITICAL scan alerts once; a honeytoken leak alerts with its own event; ordinary scans do not.
    Expected: critical_incident, honeytoken_hit, nothing"""
    calls = []
    monkeypatch.setattr(alerts, "notify", lambda event, key="", **f: calls.append((event, f)) or True)
    services.policy_check(f"το κλειδί είναι {OPENAI}", user_id="team:IT", provider="chatgpt", confirm_warning=False)
    assert calls[-1][0] == "critical_incident" and calls[-1][1]["finding_types"]
    assert OPENAI not in json.dumps(calls)
    monkeypatch.setattr(honeytokens, "find", lambda text, ents: [4] if AFM in text else [])
    monkeypatch.setattr(honeytokens, "record_hits", lambda *a: None)
    services.policy_check(f"ΑΦΜ {AFM}", user_id="team:IT", provider="claude", confirm_warning=False)
    assert calls[-1][0] == "honeytoken_hit" and calls[-1][1]["incident_id"]
    n = len(calls)
    services.policy_check("Γράψε μια περίληψη", user_id="team:IT", provider="chatgpt", confirm_warning=False)
    assert len(calls) == n


def test_admin_status_shows_channels_without_addresses(fresh, monkeypatch):
    monkeypatch.setenv("ALERT_WEBHOOK_URL", "https://hooks.example.com/secret-path")
    out = routes_alerts.alert_status()
    assert {"name": "webhook", "configured": True} in out["channels"]
    assert "secret-path" not in json.dumps(out)
    assert {e["key"] for e in out["events"]} == set(alerts.EVENTS)


def test_admin_test_alert_goes_through_the_outbox(fresh, monkeypatch):
    """POST /api/admin/alerts/test queues a delivery (it used a thread pool that no longer exists).
    Expected: queued; the channel receives the test alert"""
    from security.test_api_endpoints import req as make_req
    got = []

    class Ok:
        name = "ok"
        def configured(self): return True
        def send(self, alert): got.append(alert)
    monkeypatch.setattr(alerts, "CHANNELS", [Ok()])
    monkeypatch.setattr(routes_alerts, "admin_actor", lambda r: ("admin@example.com", 1))
    from core import state
    assert routes_alerts.alert_test(make_req(path="/api/admin/alerts/test"))["queued"] is True
    store = state.get_store()
    store._pool.shutdown(wait=True)
    assert got and got[0]["provider"] == "test"
