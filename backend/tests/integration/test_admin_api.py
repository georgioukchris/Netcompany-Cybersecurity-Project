"""Admin console routes (api/routes_admin.py) over HTTP against a real PostgreSQL: incident queue,
case view, actions, CSV, intelligence, Shadow AI inventory and audit, and how database errors
surface (503 from one central handler; a programming error stays a 500)."""
import csv
import io

import pytest

pytest.importorskip("psycopg")
from core import database
import psycopg

pytestmark = pytest.mark.usefixtures("real_database")


def new_incident(source="team:Integration", risk="HIGH"):
    return database.save_incident(source, "chatgpt", "BLOCK", risk, [{"type": "IBAN", "count": 2}])


def test_incident_queue_case_view_and_lifecycle(api):
    """Expected: the new incident is in the queue; the case view has analysis and activity; the actions
    run ACKNOWLEDGE -> INVESTIGATE -> RESOLVE with the signed-in admin as analyst (not the body's);
    a final state cannot be left (409); unknown incident 404"""
    admin = api.admin()
    me = admin.get("/api/auth/me").json()["user"]["email"]
    incident = new_incident()
    queue = admin.get("/api/admin/incidents", params={"q": f"#{incident['id']}", "limit": 200}).json()
    assert any(i["id"] == incident["id"] for i in queue["incidents"]) and queue["stats"]["latest_id"] >= incident["id"]
    case = admin.get(f"/api/admin/incidents/{incident['id']}").json()
    assert case["incident"]["id"] == incident["id"] and "analysis" in case and case["install"] is None
    path = f"/api/admin/incidents/{incident['id']}/actions"
    for action in ("ACKNOWLEDGE", "INVESTIGATE"):
        r = admin.post(path, json={"action": action, "analyst": "someone-else"})
        assert r.status_code == 200, r.text
    assert admin.post(path, json={"action": "RESOLVE", "analyst": "x1", "resolution_category": "FALSE_POSITIVE"}).status_code == 422
    done = admin.post(path, json={"action": "RESOLVE", "analyst": "x1", "note": "Ελέγχθηκε, ψευδώς θετικό.",
                                  "resolution_category": "FALSE_POSITIVE"}).json()["incident"]
    assert done["status"] == "RESOLVED" and done["assigned_to"] == me
    assert admin.post(path, json={"action": "ACKNOWLEDGE", "analyst": "x1"}).status_code == 409
    activity = admin.get(f"/api/admin/incidents/{incident['id']}").json()["activity"]
    assert {a["analyst"] for a in activity} == {me}
    assert admin.get("/api/admin/incidents/999999999").status_code == 404
    assert admin.post("/api/admin/incidents/999999999/actions", json={"action": "ACKNOWLEDGE", "analyst": "x1"}).status_code == 404


def test_csv_export_is_spreadsheet_safe(api):
    """Expected: CSV with the header row, the incident, and a formula-looking value neutralised"""
    admin = api.admin()
    incident = new_incident(source="=HYPERLINK(\"http://evil\")")
    r = admin.get("/api/admin/incidents.csv", params={"q": str(incident["id"])})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    rows = list(csv.reader(io.StringIO(r.text.lstrip("﻿"))))
    assert rows[0][0] == "id"
    mine = [row for row in rows[1:] if row[0] == str(incident["id"])]
    assert mine and mine[0][6].startswith("'=")


def test_intelligence_windows(api):
    """Expected: 1, 24 and 168 hours answer; anything else is 422"""
    admin = api.admin()
    new_incident()
    for hours in (1, 24, 168):
        assert admin.get("/api/admin/intelligence", params={"hours": hours}).status_code == 200
    assert admin.get("/api/admin/intelligence", params={"hours": 5}).status_code == 422
    assert admin.get("/api/admin/policy").json()["rows"]


def test_shadow_ai_inventory_status_change_is_audited(api):
    """Expected: a status change is stored, audited with the admin's e-mail, and an unknown tool is 404;
    the demo seed adds events that the events view shows"""
    admin = api.admin()
    me = admin.get("/api/auth/me").json()["user"]["email"]
    tools = admin.get("/api/admin/shadow/inventory").json()["tools"]
    tool = tools[0]
    new_status = "UNAPPROVED" if tool["status"] != "UNAPPROVED" else "APPROVED"
    r = admin.patch(f"/api/admin/shadow/tools/{tool['id']}", json={"status": new_status})
    assert r.status_code == 200 and r.json()["tool"]["status"] == new_status
    audit = admin.get("/api/admin/security-audit").json()["events"]
    assert any(e["action"] == "AI_TOOL_STATUS" and e["actor"] == me and e["target"] == tool["domain"] for e in audit)
    assert admin.patch("/api/admin/shadow/tools/999999999", json={"status": "APPROVED"}).status_code == 404
    assert admin.post("/api/admin/shadow/demo-seed").json()["inserted"] == 48
    events = admin.get("/api/admin/shadow/events", params={"limit": 500}).json()["events"]
    assert events
    admin.patch(f"/api/admin/shadow/tools/{tool['id']}", json={"status": tool["status"]})   # put it back


def test_database_errors_are_503_and_bugs_stay_500(api, monkeypatch):
    """One central handler: a database outage on any admin route is 503 with a plain message; a
    programming error is not disguised as an outage.
    Expected: OperationalError -> 503; AttributeError -> 500"""
    from api import routes_admin
    admin = api.admin()

    def outage(*a, **k):
        raise psycopg.OperationalError("connection refused")

    monkeypatch.setattr(routes_admin, "get_shadow_inventory", outage)
    r = admin.get("/api/admin/shadow/inventory")
    assert r.status_code == 503 and "connection refused" not in r.text

    def bug(*a, **k):
        raise AttributeError("'Connection' object has no attribute 'executemany'")

    monkeypatch.setattr(routes_admin, "seed_demo_shadow_events", bug)
    r = admin.post("/api/admin/shadow/demo-seed")
    assert r.status_code == 500 and "executemany" not in r.text


def test_case_view_shows_the_decision_receipt(api):
    """The receipt saved with the incident (migration 0002) comes back in the case view.
    Expected: same stages / types / rules as stored"""
    admin = api.admin()
    receipt = [{"stage": "scanner", "types": ["IBAN"]}, {"stage": "policy", "action": "WARN", "rules": ["IBAN=WARN_REDACT"]}]
    incident = database.save_incident("team:Receipt", "chatgpt", "WARN", "HIGH", [{"type": "IBAN", "count": 1}],
                                      decision=receipt)
    case = admin.get(f"/api/admin/incidents/{incident['id']}").json()
    assert case["incident"]["decision"] == receipt
