"""Metrics (metrics.py, GET /metrics) and the security event catalogue (event_catalog.py)."""
# ruff: noqa: F811  (pytest fixture "db" imported from test_api_endpoints)
import re
from pathlib import Path


from security.test_api_endpoints import db, expect_status, req  # noqa: F401
from observability import event_catalog
from observability import metrics
from observability import security_log
from api import routes_metrics, services
from security.helpers import each

BACKEND = Path(__file__).resolve().parents[2]


def test_every_emitted_event_is_catalogued():
    """A new security_log.event("...") must get its ECS classification in event_catalog.py.
    Expected: every event name in the code is in EVENTS"""
    names = set()
    for path in BACKEND.rglob("*.py"):
        if "tests" in path.parts:
            continue
        names |= set(re.findall(r'security_log\.event\(\s*"([a-z_]+)"', path.read_text(encoding="utf-8")))
    assert names and names <= set(event_catalog.EVENTS), sorted(names - set(event_catalog.EVENTS))


def test_events_carry_their_ecs_classification():
    record = security_log.event("login_failed", user="a@b.gr")
    assert record["event.category"] == "authentication" and record["event.outcome"] == "failure"
    assert record["event.action"] == "login_failed"


def test_decisions_are_counted_without_values(db):
    """Expected: a decision and its finding types are counted; no value or identity in the output"""
    metrics.reset()
    services.policy_check("ΑΦΜ: 094014201", "team:Finance", "chatgpt", False)
    out = metrics.render()
    assert 'nexguard_findings_total{type="AFM"} 1' in out and "nexguard_decisions_total{" in out
    assert "nexguard_scan_seconds_count 1" in out
    assert "094014201" not in out and "Finance" not in out


def test_metrics_endpoint_needs_its_token(monkeypatch):
    """Expected: 404 without METRICS_TOKEN; 401 with a wrong token; text format with the right one"""
    monkeypatch.delenv("METRICS_TOKEN", raising=False)
    expect_status(lambda: routes_metrics.prometheus(req(method="GET", path="/metrics")), 404)
    monkeypatch.setenv("METRICS_TOKEN", "m" * 40)
    expect_status(lambda: routes_metrics.prometheus(req(method="GET", path="/metrics", headers={"authorization": "Bearer x"})), 401)
    r = routes_metrics.prometheus(req(method="GET", path="/metrics", headers={"authorization": "Bearer " + "m" * 40}))
    assert b"nexguard_up 1" in r.body and b"nexguard_build_info" in r.body


def test_label_values_are_escaped():
    def check(value):
        metrics.reset()
        metrics.inc("t_total", "test", kind=value)
        assert value.replace("\\", "\\\\").replace('"', '\\"') in metrics.render()
    each(['a"b', "a\\b"], check)
