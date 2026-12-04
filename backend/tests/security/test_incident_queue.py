"""Server-side incident queue (api/incident_filters.py, /api/admin/incidents[.csv]): filter
validation, LIKE escaping, triage order, paging bounds, CSV content and formula-injection safety."""
import csv
import io
import json
import os


from security import fastapi_shim

fastapi_shim.install()
os.environ.setdefault("DATABASE_URL", "postgresql://unused")
from api import routes_admin  # noqa: E402
from api.incident_filters import parse_filters  # noqa: E402
from security.helpers import CARD, each  # noqa: E402
from security.test_api_endpoints import expect_status, req  # noqa: E402

NOW = "2026-11-30T10:00:00+00:00"


def incident(i, **kw):
    return {"id": i, "user_id": "team:Finance", "tool_name": "chatgpt", "action": "BLOCK", "risk": "CRITICAL",
            "findings": [{"type": "CREDIT_CARD", "count": 1}], "created_at": NOW, "status": "OPEN",
            "assigned_to": None, "resolution_category": None, "resolution_note": None, "status_updated_at": None,
            "user_confirmed_at": None, "content_type": "text", **kw}


def test_filters_are_parsed_and_validated():
    """Known values become bound parameters; anything else is refused (422).
    Expected: ACTIVE -> 3 statuses + triage; category -> its finding types; bad values 422"""
    f, triage = parse_filters(status="active", risk="critical", category="CREDENTIALS", provider="chatgpt")
    assert f["statuses"] == ["OPEN", "ACKNOWLEDGED", "INVESTIGATING"] and triage
    assert f["risk"] == "CRITICAL" and "API_SECRET" in f["types"] and f["provider"] == "chatgpt"
    assert parse_filters(status="RESOLVED")[1] is False and "statuses" not in parse_filters()[0]
    threat = ["OBFUSCATED_TEXT", "PROMPT_INJECTION", "UNAPPROVED_AI_TOOL", "UNINSPECTABLE_FILE"]   # evasion included
    assert parse_filters(category="THREAT")[0]["types"] == threat
    assert parse_filters(category="THREAT")[0]["types_path"] == \
        "$[*] ? (" + " || ".join(f'@.type == "{t}"' for t in threat) + ")"
    for bad in ({"status": "DELETED"}, {"risk": "EXTREME"}, {"category": "X"}, {"since": "yesterday"}, {"provider": "x" * 101}):
        expect_status(lambda b=bad: parse_filters(**b), 422)


def test_search_text_is_escaped():
    def check(case):
        f, _ = parse_filters(q=case["q"])
        assert f["q"] == case["like"] and f["q_id"] == case["id"]
    each([
        {"q": "50%_off", "like": "%50\\%\\_off%", "id": None, "desc": "LIKE wildcards are literal"},
        {"q": "#42", "like": "%#42%", "id": 42, "desc": "incident number"},
        {"q": "' OR 1=1 --", "like": "%' OR 1=1 --%", "id": None, "desc": "SQL text is only a value"},
    ], check)


def test_queue_pages_and_returns_stats(monkeypatch):
    calls = []
    monkeypatch.setattr(routes_admin, "search_incidents",
                        lambda f, limit, offset, triage: calls.append((f, limit, offset, triage)) or ([incident(1)], 321))
    monkeypatch.setattr(routes_admin, "incident_stats", lambda: {"open": 5, "latest_id": 99})
    out = routes_admin.admin_incidents(req(method="GET"), status="ACTIVE", limit=10_000, offset=-5)
    assert out["total"] == 321 and out["stats"]["latest_id"] == 99
    assert out["incidents"][0]["primary_category"] == "FINANCIAL"
    assert calls[0][1:] == (200, 0, True)                      # limit and offset clamped, triage order


def test_csv_export_is_metadata_only_and_formula_safe(monkeypatch):
    """The CSV has the queue's metadata columns; a cell that starts like a formula is neutralised.
    Expected: header + rows; '=HYPERLINK…' exported as text; no values; BOM for Excel"""
    rows = [incident(1, resolution_note="=HYPERLINK(\"http://evil\")", assigned_to="@admin"),
            incident(2, findings=[{"type": "AFM", "count": 2}], risk="MEDIUM", action="REDACT")]
    monkeypatch.setattr(routes_admin, "search_incidents", lambda f, limit, offset, triage: (rows, 2))
    monkeypatch.setattr(routes_admin, "admin_actor", lambda request: ("admin@example.com", 1))
    resp = routes_admin.admin_incidents_csv(req(method="GET"), status="ACTIVE")
    text = resp.body.decode("utf-8")
    assert text.startswith("﻿") and "attachment;" in resp.headers["content-disposition"]
    table = list(csv.reader(io.StringIO(text.lstrip("﻿"))))
    assert table[0] == list(routes_admin.CSV_COLUMNS) and len(table) == 3
    row = dict(zip(table[0], table[1], strict=True))
    assert row["resolution_note"].startswith("'=") and row["assigned_to"] == "'@admin"
    assert dict(zip(table[0], table[2], strict=True))["finding_types"] == "AFM:2"
    assert CARD not in text and "prompt" not in table[0]


def test_csv_cells_cannot_start_a_formula():
    def check(case):
        assert routes_admin.csv_cell(case["v"]).startswith("'")
    each([{"v": v, "desc": repr(v)} for v in ("=1+1", "+cmd", "-2", "@SUM(A1)", "\tx")], check)


def test_csv_respects_the_same_filters(monkeypatch):
    seen = []
    monkeypatch.setattr(routes_admin, "search_incidents", lambda f, limit, offset, triage: seen.append((f, limit)) or ([], 0))
    monkeypatch.setattr(routes_admin, "admin_actor", lambda request: ("a", 1))
    routes_admin.admin_incidents_csv(req(method="GET"), risk="HIGH", category="MEDICAL")
    assert seen[0][0]["risk"] == "HIGH" and "HEALTH_DATA" in seen[0][0]["types"]
    assert seen[0][1] == routes_admin.CSV_MAX_ROWS
    expect_status(lambda: routes_admin.admin_incidents_csv(req(method="GET"), status="nope"), 422)
    assert json.dumps(seen[0][0])                               # plain values only


def test_one_persons_incidents_only_under_an_authorised_investigation(monkeypatch):
    """The analyst types a colleague's identifier: free text never matches people; the `person` filter is
    refused (403) until legal + DPO approve an investigation of that person, then allowed and logged.
    Expected: q has no person; 403 without investigation (queue and CSV); with investigation #7 the filter is
    passed to the database and an audit event names investigation 7 (not the person)"""
    f, _ = parse_filters(q="maria@corp.gr")
    assert f["person"] is None
    assert parse_filters(person="  team:Finance ")[0]["person"] == "team:Finance"
    expect_status(lambda: parse_filters(person="x" * 201), 422)
    calls, events = [], []
    monkeypatch.setattr(routes_admin, "search_incidents", lambda f, limit, offset, triage: calls.append(f) or ([], 0))
    monkeypatch.setattr(routes_admin, "incident_stats", lambda: {})
    monkeypatch.setattr(routes_admin.security_log, "event", lambda name, **kw: events.append((name, kw)))
    monkeypatch.setattr(routes_admin.compliance_store, "investigation_for_person", lambda p: None)
    expect_status(lambda: routes_admin.admin_incidents(req(method="GET"), person="team:Finance"), 403)
    expect_status(lambda: routes_admin.admin_incidents_csv(req(method="GET"), person="team:Finance"), 403)
    assert calls == [] and events == []
    monkeypatch.setattr(routes_admin.compliance_store, "investigation_for_person",
                        lambda p: 7 if p == "team:Finance" else None)
    routes_admin.admin_incidents(req(method="GET"), person="team:Finance")
    assert calls[0]["person"] == "team:Finance"
    assert events[0][0] == "investigation_context_viewed" and events[0][1]["investigation_id"] == 7
    assert "team:Finance" not in json.dumps(events[0][1])
