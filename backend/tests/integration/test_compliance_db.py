"""Compliance Center against a real PostgreSQL and the real FastAPI app: tenant isolation in SQL, the
end-to-end flow (profile -> applicability -> four-eyes approval -> evidence -> verification -> VERIFIED ->
reports), tamper evidence of the evidence chain + audit ledger, retention purge and the API role's grants."""
import os

import pytest

from integration.helpers import unique_email

pytest.importorskip("psycopg")
from identity import auth
from core import database
from observability import ledger
from compliance import evidence as ev
from compliance import store


def _user(role="user"):
    return auth.create_user(unique_email("cc"), role.title(), role, "Correct-Horse-Battery-9")


def _tenant(admin):
    slug = unique_email("t").split("@")[0].replace(".", "-").replace("_", "-").lower()[:30]
    return store.create_tenant(slug, "Test org", admin["id"], admin)


def test_store_isolates_tenants(real_database):
    a, b = _user(), _user()
    ta, tb = _tenant(a), _tenant(b)
    rid = store.create_record(ta["id"], "gdpr_inventory", {"title": "HR"}, "active", None, a)
    assert store.get_record(ta["id"], rid)["data"]["title"] == "HR"
    assert store.get_record(tb["id"], rid) is None                     # IDOR in SQL
    assert store.update_record(tb["id"], rid, 1, {"title": "x"}, b) == "missing"
    assert store.move_record(tb["id"], rid, "active", "retired", b) is False
    assert store.membership(ta["slug"], b["id"]) is None


def test_update_detects_concurrent_changes(real_database):
    a = _user()
    t = _tenant(a)
    rid = store.create_record(t["id"], "gdpr_inventory", {"title": "v1"}, "active", None, a)
    assert store.update_record(t["id"], rid, 1, {"title": "v2"}, a) == "ok"
    assert store.update_record(t["id"], rid, 1, {"title": "v3"}, a) == "conflict"


def test_evidence_chain_and_ledger_anchor(real_database):
    a, rev = _user(), _user()
    t = _tenant(a)
    store.grant(t["id"], rev["email"], "internal_auditor", a)
    eid = store.create_evidence(t["id"], framework="gdpr", requirement_id="GDPR-32", control_id=None, evidence_type="policy",
                                title="Policy", body={"summary": "v1"}, expires_at=None, retention_days=365, actor=a)
    store.add_evidence_version(t["id"], eid, {"summary": "v2"}, a)
    row = store.get_evidence(t["id"], eid)
    assert ev.verify_chain(t["id"], eid, row["versions"])["ok"] and row["current_version"] == 2
    assert store.review_evidence(t["id"], eid, "verified", a) is False          # own evidence
    assert store.review_evidence(t["id"], eid, "verified", rev) is True
    with database.get_connection() as conn:
        assert ledger.verify(conn)["ok"]
        last = conn.execute("SELECT action FROM audit_ledger WHERE kind = 'compliance' ORDER BY seq DESC LIMIT 1").fetchone()
    assert last["action"] == "EVIDENCE_VERIFIED"
    # The owner (database access) edits a version: the chain check finds it.
    with database.get_connection() as conn:
        conn.execute("UPDATE compliance_evidence_versions SET body = '{\"summary\": \"forged\"}' WHERE evidence_id = %s AND version = 1",
                     (eid,))
    assert not ev.verify_chain(t["id"], eid, store.get_evidence(t["id"], eid)["versions"])["ok"]


def test_new_version_needs_a_new_review(real_database):
    a, rev = _user(), _user()
    t = _tenant(a)
    eid = store.create_evidence(t["id"], framework="gdpr", requirement_id="GDPR-32", control_id=None, evidence_type="policy",
                                title="P", body={"summary": "v1"}, expires_at=None, retention_days=365, actor=a)
    store.review_evidence(t["id"], eid, "verified", rev)
    store.add_evidence_version(t["id"], eid, {"summary": "changed"}, a)
    assert store.get_evidence(t["id"], eid)["verification"] == "unverified"


def test_last_compliance_admin_cannot_be_removed(real_database):
    a = _user()
    t = _tenant(a)
    assert store.revoke(t["id"], a["id"], "compliance_admin", a) == "last_admin"


def test_retention_purge_removes_expired_items(real_database):
    a = _user()
    t = _tenant(a)
    eid = store.create_evidence(t["id"], framework="gdpr", requirement_id="GDPR-32", control_id=None, evidence_type="policy",
                                title="Old", body={"summary": "x"}, expires_at=None, retention_days=30, actor=a)
    with database.get_connection() as conn:
        conn.execute("UPDATE compliance_evidence SET retention_until = CURRENT_DATE - 1 WHERE id = %s", (eid,))
    assert store.purge_expired()["compliance_evidence"] >= 1
    assert store.get_evidence(t["id"], eid) is None


def test_end_to_end_over_http(api, monkeypatch):
    monkeypatch.setenv("COMPLIANCE_MFA", "optional")
    admin_row = api.new_user("admin")
    legal_row, auditor_row, dpo_row = api.new_user(), api.new_user(), api.new_user()
    admin = api.sign_in(admin_row["email"])
    slug = unique_email("org").split("@")[0].replace(".", "-").replace("_", "-").lower()[:30]
    assert admin.post("/api/v1/compliance/tenants", json={"slug": slug, "name": "Org"}).status_code == 201
    base = f"/api/v1/compliance/t/{slug}"
    for email, role in ((legal_row["email"], "legal_reviewer"), (auditor_row["email"], "internal_auditor"),
                        (dpo_row["email"], "dpo")):
        assert admin.post(f"{base}/members", json={"email": email, "role": role}).status_code == 201
    legal, auditor, dpo = api.sign_in(legal_row["email"]), api.sign_in(auditor_row["email"]), api.sign_in(dpo_row["email"])
    outsider = api.sign_in(api.new_user()["email"])
    assert outsider.get(f"{base}/overview").status_code == 404

    facts = {"processes_personal_data": True, "established_in_eu": True, "employees_in_greece": True}
    assert admin.put(f"{base}/profile", json={"facts": facts}).status_code == 200
    prof = admin.get(f"{base}/profile").json()
    assert prof["proposals"]["gdpr"]["result"] is True
    dec = admin.post(f"{base}/applicability/gdpr", json={"applicable": True, "reasoning": "Εγκατάσταση στην Ελλάδα, δεδομένα εργαζομένων."})
    assert dec.status_code == 201
    review = f"{base}/applicability/decisions/{dec.json()['id']}/review"
    assert admin.post(review, json={"approve": True}).status_code == 403          # four-eyes
    assert legal.post(review, json={"approve": True}).status_code == 200

    ev_id = admin.post(f"{base}/evidence", json={"requirement_id": "GDPR-32", "evidence_type": "policy", "title": "Πολιτική",
                                                 "body": {"summary": "Εγκρίθηκε 2026"}}).json()["id"]
    auto = admin.post(f"{base}/evidence/collect", json={"collector": "admin_mfa", "requirement_id": "GDPR-32",
                                                         "control_id": "CTL-MFA"})
    assert auto.status_code == 201
    assert admin.put(f"{base}/requirements/GDPR-32/status", json={"status": "VERIFIED"}).status_code == 409
    assert auditor.post(f"{base}/evidence/{ev_id}/review", json={"decision": "verified"}).status_code == 200
    assert auditor.put(f"{base}/requirements/GDPR-32/status", json={"status": "VERIFIED"}).status_code == 200
    detail = admin.get(f"{base}/evidence/{ev_id}").json()
    assert detail["integrity"]["ok"] and detail["evidence"]["verification"] == "verified"

    rows = {r["id"]: r for r in admin.get(f"{base}/requirements?framework=gdpr").json()["requirements"]}
    assert rows["GDPR-32"]["status"] == "VERIFIED" and rows["GDPR-44"]["applies"] is None   # transfers: unanswered

    # Breaches are a sensitive register: the compliance admin (no "sensitive" permission) can neither create nor
    # see them; the DPO can, and sees the 72-hour deadline.
    breach = {"data": {"title": "Λάθος αποστολή", "detected_at": "2026-12-01T09:00:00Z", "description": "x",
                       "risk": "risk"}}
    assert admin.post(f"{base}/registers/gdpr_breach", json=breach).status_code == 403
    created = dpo.post(f"{base}/registers/gdpr_breach", json=breach)
    assert created.status_code == 201
    assert any(d["key"] == "breach_dpa" for d in dpo.get(f"{base}/overview").json()["deadlines"])
    assert not any(d["key"] == "breach_dpa" for d in admin.get(f"{base}/overview").json()["deadlines"])
    assert admin.get(f"{base}/records/{created.json()['id']}").status_code == 404

    csv = admin.get(f"{base}/reports/unified.csv")
    assert csv.status_code == 200 and "GDPR-32" in csv.text
    html = admin.get(f"{base}/reports/gdpr.html")
    assert "attachment" in html.headers["content-disposition"] and "default-src 'none'" in html.headers["content-security-policy"]
    assert admin.post(f"{base}/assessments").status_code == 201
    assert admin.get(f"{base}/assessments").json()["assessments"]
    # Cross-site write rejected even with a valid session.
    assert admin.client.post(f"{base}/members", json={"email": "x@y.gr", "role": "dpo"},
                             headers={"origin": "https://evil.example"}).status_code == 403



@pytest.mark.skipif(not os.getenv("AI_SHIELD_TEST_APP_DATABASE_URL"), reason="no app-role database URL")
def test_the_api_role_cannot_rewrite_compliance_history():
    """Expected: as the API's role, UPDATE / TRUNCATE of evidence versions and status history are refused"""
    import psycopg
    with psycopg.connect(os.environ["AI_SHIELD_TEST_APP_DATABASE_URL"], autocommit=True) as conn:
        for sql in ("UPDATE compliance_evidence_versions SET body = '{}'", "TRUNCATE compliance_evidence_versions",
                    "UPDATE compliance_status_history SET note = 'x'", "UPDATE compliance_record_events SET action = 'x'"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(sql)


def test_only_an_authorised_current_investigation_unlocks_a_persons_history(real_database):
    """Investigation of the default organisation for incidents 9001 and 9003, period around today.
    Expected: None while requested; the record id once authorized, only for the incidents it names and only
    inside its period; another tenant's investigation never counts; closed again -> None"""
    from datetime import date, timedelta
    admin = _user("admin")
    with database.get_connection() as conn:
        default = conn.execute("SELECT id FROM compliance_tenants WHERE slug = 'default'").fetchone()
    today = date.today()  # noqa: DTZ011 - same calendar day as the server code under test
    data = {"title": "Πιθανή διαρροή IBAN", "incident_ids": "9001, #9003", "subject_ref": "team:Finance",
            "scope": "περιστατικά DLP", "period_from": (today - timedelta(days=1)).isoformat(),
            "period_to": (today + timedelta(days=7)).isoformat()}
    rid = store.create_record(default["id"], "gr_investigations", data, "requested", None, admin)
    assert store.authorised_investigation(9001) is None
    assert store.move_record(default["id"], rid, "requested", "authorized", admin)
    assert store.authorised_investigation(9001) == rid and store.authorised_investigation(9003) == rid
    assert store.authorised_investigation(9002) is None
    assert store.authorised_investigation(9001, today=today + timedelta(days=30)) is None
    other = _tenant(admin)
    store.create_record(other["id"], "gr_investigations", {**data, "incident_ids": "9010"}, "authorized", None, admin)
    assert store.authorised_investigation(9010) is None
    assert store.move_record(default["id"], rid, "authorized", "in_progress", admin)
    assert store.move_record(default["id"], rid, "in_progress", "closed", admin)
    assert store.authorised_investigation(9001) is None


def test_person_search_matches_the_encrypted_subject_of_a_current_investigation(real_database):
    """The subject is stored encrypted; the lookup decrypts it on the server, case-insensitively.
    Expected: match only while authorized and in period; another subject never matches"""
    from datetime import date, timedelta
    admin = _user("admin")
    with database.get_connection() as conn:
        default = conn.execute("SELECT id FROM compliance_tenants WHERE slug = 'default'").fetchone()
    today = date.today()  # noqa: DTZ011 - same calendar day as the server code under test
    subject = unique_email("subject")
    data = {"title": "Διερεύνηση προσώπου", "incident_ids": "", "subject_ref": subject, "scope": "DLP",
            "period_from": today.isoformat(), "period_to": (today + timedelta(days=3)).isoformat()}
    rid = store.create_record(default["id"], "gr_investigations", data, "requested", None, admin)
    assert store.investigation_for_person(subject) is None
    assert store.move_record(default["id"], rid, "requested", "authorized", admin)
    assert store.investigation_for_person(subject.upper()) == rid
    assert store.investigation_for_person("someone.else@corp.gr") is None
    assert store.investigation_for_person(subject, today=today + timedelta(days=10)) is None
