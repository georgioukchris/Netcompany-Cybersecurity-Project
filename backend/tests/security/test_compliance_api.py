"""Compliance API security: authentication, MFA, tenant isolation (IDOR), role permissions, CSRF (Origin),
mass assignment, the VERIFIED / four-eyes rules, sensitive data and reports. The store is an in-memory fake
with the same tenant filtering as compliance/store.py (the SQL itself: tests/integration/test_compliance_db.py)."""
import io
import itertools
import os
from datetime import UTC, datetime

import pydantic
import pytest

from security import fastapi_shim

fastapi_shim.install()
os.environ.setdefault("DATABASE_URL", "postgresql://unused")
os.environ.setdefault("DATA_ENCRYPTION_KEY", "k" * 48)

from fastapi import HTTPException  # noqa: E402

from identity import auth  # noqa: E402
from api.compliance import evidence as evidence_api  # noqa: E402
from api.compliance import members as members_api  # noqa: E402
from api.compliance import registers as registers_api  # noqa: E402
from api.compliance import reports as reports_api  # noqa: E402
from api.compliance import requirements as requirements_api  # noqa: E402
from compliance import evidence as ev  # noqa: E402
from compliance import registry, store  # noqa: E402
from security.test_api_endpoints import req  # noqa: E402

ORIGIN = "http://localhost:8000"
USERS = {  # session token -> user
    "admin": {"id": 1, "email": "admin@corp.gr", "display_name": "Admin", "role": "admin", "mfa": True},
    "dpo": {"id": 2, "email": "dpo@corp.gr", "display_name": "DPO", "role": "user", "mfa": True},
    "sec": {"id": 3, "email": "sec@corp.gr", "display_name": "Sec", "role": "user", "mfa": True},
    "exec": {"id": 4, "email": "ceo@corp.gr", "display_name": "CEO", "role": "user", "mfa": True},
    "auditor": {"id": 5, "email": "aud@corp.gr", "display_name": "Aud", "role": "user", "mfa": True},
    "outsider": {"id": 6, "email": "other@else.gr", "display_name": "Other", "role": "user", "mfa": True},
    "nomfa": {"id": 7, "email": "nomfa@corp.gr", "display_name": "NoMfa", "role": "user", "mfa": False},
}


class FakeStore:
    def __init__(self):
        self.tenants = {"acme": {"id": 1, "slug": "acme", "name": "Acme", "settings": {}},
                        "other": {"id": 2, "slug": "other", "name": "Other", "settings": {}}}
        self.members = {(1, 1): {"compliance_admin"}, (1, 2): {"dpo"}, (1, 3): {"security_officer"},
                        (1, 4): {"executive_readonly"}, (1, 5): {"internal_auditor"}, (1, 7): {"dpo"},
                        (2, 6): {"compliance_admin"}}
        self.records, self.evidence, self.statuses = {}, {}, {}
        self.ids = itertools.count(100)

    def membership(self, slug, user_id):
        t = self.tenants.get(slug)
        roles = self.members.get((t["id"], user_id)) if t else None
        return (t, set(roles)) if roles else None

    # records (tenant-filtered like the SQL)
    def create_record(self, tid, register, data, state, retention, actor):
        rid = next(self.ids)
        self.records[rid] = {"id": rid, "tenant": tid, "register": register, "data": data, "state": state, "version": 1,
                             "created_by": actor["id"], "created_at": datetime.now(UTC), "updated_by": actor["id"],
                             "updated_at": datetime.now(UTC), "retention_until": None}
        return rid

    def get_record(self, tid, rid):
        r = self.records.get(rid)
        return r if r and r["tenant"] == tid else None

    def list_records(self, tid, register, limit=500):
        return [r for r in self.records.values() if r["tenant"] == tid and r["register"] == register]

    def update_record(self, tid, rid, version, data, actor):
        r = self.records.get(rid)
        if not r or r["tenant"] != tid:
            return "missing"
        if r["version"] != version:
            return "conflict"
        r["data"] = {**r["data"], **data}
        r["version"] += 1
        return "ok"

    def move_record(self, tid, rid, frm, to, actor):
        r = self.get_record(tid, rid)
        if not r or r["state"] != frm:
            return False
        r["state"] = to
        return True

    # evidence
    def create_evidence(self, tid, **kw):
        eid = next(self.ids)
        self.evidence[eid] = {"id": eid, "tenant": tid, "author_id": kw["actor"]["id"], "verification": "unverified",
                              "requirement_id": kw["requirement_id"], "expires_at": None, "body": kw["body"]}
        return eid

    def get_evidence(self, tid, eid):
        e = self.evidence.get(eid)
        if not e or e["tenant"] != tid:
            return None
        body = e["body"]
        at = datetime(2026, 12, 1, tzinfo=UTC)
        h = ev.content_hash(body)
        chain = ev.chain_hash(ev.GENESIS, tenant_id=tid, evidence_id=eid, version=1, body_hash=h, author_id=e["author_id"], created_at=at)
        return {**e, "chain_head": chain, "reviewer_id": None, "versions": [
            {"version": 1, "body": body, "content_hash": h, "prev_hash": ev.GENESIS, "chain_hash": chain,
             "created_by": e["author_id"], "created_at": at}]}

    def review_evidence(self, tid, eid, decision, actor):
        e = self.evidence.get(eid)
        if not e or e["tenant"] != tid or e["author_id"] == actor["id"]:
            return False
        e["verification"] = decision
        return True

    def verified_evidence(self, tid, requirement_id=None):
        out = {}
        for e in self.evidence.values():
            if e["tenant"] == tid and e["verification"] == "verified" and requirement_id in (None, e["requirement_id"]):
                out.setdefault(e["requirement_id"], []).append(e)
        return out

    def set_status(self, tid, rid, version, status, **kw):
        self.statuses[(tid, rid)] = status

    def is_member(self, tid, uid):
        return any(t == tid and u == uid for t, u in self.members)

    def member_names(self, tid):
        return {u["id"]: u["display_name"] for u in USERS.values()}


@pytest.fixture
def fake(monkeypatch):
    f = FakeStore()
    sessions = dict(USERS)
    monkeypatch.setattr(auth, "session_user", lambda tok: sessions.get(tok))
    for name in ("membership", "create_record", "get_record", "list_records", "update_record", "move_record", "create_evidence",
                 "get_evidence", "review_evidence", "verified_evidence", "set_status", "is_member", "member_names"):
        monkeypatch.setattr(store, name, getattr(f, name))
    monkeypatch.setattr(store, "list_evidence", lambda tid, req=None: [])
    monkeypatch.setattr(store, "statuses", lambda tid: {})
    monkeypatch.setattr(store, "profile", lambda tid: None)
    monkeypatch.setattr(store, "applicability", lambda tid: {})
    monkeypatch.setattr(store, "list_remediations", lambda tid: [])
    monkeypatch.setattr(store, "record_events", lambda tid, rid: [])
    from core import limits
    monkeypatch.setattr(limits.compliance_rate, "allow", lambda key, cost=1.0, now=None: True)
    return f


def call(fn, *args, who="dpo", method="POST", origin=ORIGIN, path="/api/v1/compliance/x", **kw):
    return fn(*args, req(method=method, path=path, cookie=who, origin=origin), **kw)


def status_of(fn, *args, **kw):
    with pytest.raises(HTTPException) as exc:
        call(fn, *args, **kw)
    return exc.value.status_code


PROC = {"title": "Μισθοδοσία", "role": "controller", "purposes": "πληρωμή", "subjects": "εργαζόμενοι",
        "data_categories": "ταυτότητα, ΙΒΑΝ", "legal_basis": "6.1.c", "legal_basis_reason": "εργατική νομοθεσία",
        "retention": "10 έτη"}


# ------------------------------------------------------------------------------------------ authentication
def test_no_session_is_401(fake):
    assert status_of(registers_api.list_register, "acme", "gdpr_processing", who="nobody", method="GET") == 401


def test_mfa_is_required_by_default(fake):
    assert status_of(registers_api.list_register, "acme", "gdpr_processing", who="nomfa", method="GET") == 403


def test_mfa_can_be_made_optional(fake, monkeypatch):
    monkeypatch.setenv("COMPLIANCE_MFA", "optional")
    assert call(registers_api.list_register, "acme", "gdpr_processing", who="nomfa", method="GET") == {"records": []}


# ------------------------------------------------------------------------------------------ tenant isolation
def test_other_tenant_answers_404_like_missing(fake):
    assert status_of(registers_api.list_register, "other", "gdpr_processing", who="dpo", method="GET") == 404
    assert status_of(registers_api.list_register, "nope", "gdpr_processing", who="dpo", method="GET") == 404


def test_record_of_another_tenant_is_invisible(fake):
    rid = fake.create_record(2, "gdpr_processing", PROC, "draft", None, USERS["outsider"])
    assert status_of(registers_api.get_record, "acme", rid, who="dpo", method="GET") == 404              # IDOR
    assert status_of(registers_api.transition, "acme", rid, registers_api.Move(to="in_review"), who="dpo") == 404


def test_evidence_of_another_tenant_cannot_be_verified(fake):
    eid = fake.create_evidence(2, requirement_id="GDPR-32", body={"summary": "x"}, actor=USERS["outsider"])
    assert status_of(evidence_api.review_evidence, "acme", eid, evidence_api.EvidenceReview(decision="verified"), who="auditor") == 404
    assert fake.evidence[eid]["verification"] == "unverified"


# ------------------------------------------------------------------------------------------ CSRF / mass assignment
def test_writes_require_same_origin(fake):
    body = registers_api.RecordCreate(data=PROC)
    assert status_of(registers_api.create_record, "acme", "gdpr_processing", body, origin=None) == 403
    assert status_of(registers_api.create_record, "acme", "gdpr_processing", body, origin="https://evil.example") == 403
    assert call(registers_api.create_record, "acme", "gdpr_processing", body)["id"]


def test_unknown_fields_are_rejected(fake):
    from pydantic import ValidationError
    with pytest.raises(ValidationError):     # extra="forbid"
        registers_api.RecordCreate(data=PROC, tenant_id=2)
    assert status_of(registers_api.create_record, "acme", "gdpr_processing", registers_api.RecordCreate(data={**PROC, "state": "approved"})) == 422


# ------------------------------------------------------------------------------------------ permissions
def test_executive_is_read_only(fake):
    assert status_of(registers_api.create_record, "acme", "gdpr_processing", registers_api.RecordCreate(data=PROC), who="exec") == 403
    assert status_of(requirements_api.set_status, "acme", "GDPR-32", requirements_api.StatusChange(status="IN_PROGRESS"), who="exec", method="PUT") == 403
    assert call(registers_api.list_register, "acme", "gdpr_processing", who="exec", method="GET") == {"records": []}


def test_sensitive_register_needs_sensitive_role(fake):
    assert status_of(registers_api.list_register, "acme", "gdpr_dsr", who="exec", method="GET") == 403
    assert status_of(registers_api.list_register, "acme", "gdpr_dsr", who="auditor", method="GET") == 403
    assert call(registers_api.list_register, "acme", "gdpr_dsr", who="dpo", method="GET") == {"records": []}


def test_personal_fields_are_encrypted_at_rest_and_masked(fake):
    data = {"title": "Αίτημα πρόσβασης", "right": "access", "received_at": "2026-12-01T10:00:00Z", "requester_ref": "Γιώργος Κ."}
    rid = call(registers_api.create_record, "acme", "gdpr_dsr", registers_api.RecordCreate(data=data), who="dpo")["id"]
    assert "Γιώργος" not in str(fake.records[rid]["data"])
    out = call(registers_api.get_record, "acme", rid, who="dpo", method="GET")["record"]
    assert out["data"]["requester_ref"] == "Γιώργος Κ."
    assert out["deadlines"][0]["key"] == "dsr_response"


@pytest.mark.parametrize("purpose", ["employee_performance_evaluation", "behavioral_profiling", "productivity_scoring"])
def test_employee_profiling_cannot_be_registered(fake, purpose):
    data = {"title": "x", "category": purpose, "legal_basis": "x", "data_collected": "x", "retention": "x", "access": "x"}
    assert status_of(registers_api.create_record, "acme", "gr_monitoring_purposes", registers_api.RecordCreate(data=data)) == 422


# ------------------------------------------------------------------------------------------ four-eyes / VERIFIED
def test_approval_needs_another_person(fake):
    rid = call(registers_api.create_record, "acme", "gdpr_processing", registers_api.RecordCreate(data=PROC), who="dpo")["id"]
    call(registers_api.transition, "acme", rid, registers_api.Move(to="in_review"), who="dpo")
    assert status_of(registers_api.transition, "acme", rid, registers_api.Move(to="approved"), who="dpo") == 403          # own record
    assert status_of(registers_api.transition, "acme", rid, registers_api.Move(to="approved"), who="sec") == 403          # no legal role
    call(registers_api.transition, "acme", rid, registers_api.Move(to="approved"), who="admin")
    assert fake.records[rid]["state"] == "approved"


def test_verified_requires_verified_evidence_from_someone_else(fake):
    body = requirements_api.StatusChange(status="VERIFIED")
    assert status_of(requirements_api.set_status, "acme", "GDPR-32", body, who="auditor", method="PUT") == 409     # no evidence
    eid = call(evidence_api.create_evidence, "acme", evidence_api.EvidenceCreate(requirement_id="GDPR-32", evidence_type="policy",
               title="Πολιτική ασφάλειας", body=evidence_api.EvidenceBody(summary="Έγκριση ΔΣ 2026")), who="sec")["id"]
    assert status_of(evidence_api.review_evidence, "acme", eid, evidence_api.EvidenceReview(decision="verified"), who="sec") == 403   # no verify role
    call(evidence_api.review_evidence, "acme", eid, evidence_api.EvidenceReview(decision="verified"), who="auditor")
    assert status_of(requirements_api.set_status, "acme", "GDPR-32", body, who="sec", method="PUT") == 403          # no verify role
    call(requirements_api.set_status, "acme", "GDPR-32", body, who="auditor", method="PUT")
    assert fake.statuses[(1, "GDPR-32")] == "VERIFIED"


def test_own_evidence_cannot_be_verified(fake):
    eid = call(evidence_api.create_evidence, "acme", evidence_api.EvidenceCreate(requirement_id="GDPR-32", evidence_type="policy",
               title="Δικό μου", body=evidence_api.EvidenceBody(summary="x")), who="auditor")["id"]
    assert status_of(evidence_api.review_evidence, "acme", eid, evidence_api.EvidenceReview(decision="verified"), who="auditor") == 403


def test_evidence_must_map_to_a_real_requirement_and_control(fake):
    bad_req = evidence_api.EvidenceCreate(requirement_id="GDPR-999", evidence_type="policy", title="x y", body=evidence_api.EvidenceBody(summary="x"))
    assert status_of(evidence_api.create_evidence, "acme", bad_req, who="sec") == 422
    bad_ctl = evidence_api.EvidenceCreate(requirement_id="GDPR-32", control_id="CTL-DORA-NOPE", evidence_type="policy", title="x y",
                                body=evidence_api.EvidenceBody(summary="x"))
    assert status_of(evidence_api.create_evidence, "acme", bad_ctl, who="sec") == 422


def test_owner_must_be_a_tenant_member(fake):
    body = requirements_api.StatusChange(status="IN_PROGRESS", owner_id=6)          # member of the other tenant only
    assert status_of(requirements_api.set_status, "acme", "GDPR-32", body, who="sec", method="PUT") == 422


def test_derived_status_cannot_be_set(fake):
    assert status_of(requirements_api.set_status, "acme", "GDPR-32", requirements_api.StatusChange(status="EXPIRED"), who="admin", method="PUT") == 409


# ------------------------------------------------------------------------------------------ reports
def test_report_is_an_attachment_with_a_strict_csp(fake, monkeypatch):
    monkeypatch.setattr(store, "list_evidence", lambda tid, req=None: [])
    resp = call(reports_api.report, "acme", "gdpr", "html", who="exec", method="GET")
    assert resp.headers["content-disposition"].startswith("attachment;")
    assert "default-src 'none'" in resp.headers["content-security-policy"]
    assert "ΔΕΝ αποτελεί πιστοποίηση" in resp.body.decode()


def test_legal_review_pack_lists_the_catalogues_and_leaves_the_verdict_to_the_reviewer(fake, monkeypatch):
    """The pack for the lawyer / DPO: every requirement of every catalogue with its source and dates, the
    catalogue version + checksum the in-app approval is tied to, and EMPTY verdict columns (the pack never
    says a requirement is right). A review of an older catalogue is shown as needing a new review.
    Expected: all requirements in the CSV, verdict cells empty, draft / not-certification notices in the HTML"""
    reg = registry.load()
    cat = reg.catalogs["gdpr"]
    monkeypatch.setattr(store, "catalog_reviews", lambda tid: {"gdpr": {
        "checksum": "0" * 64, "catalog_version": "2026.01.1", "decision": "approved", "reviewed_at": "2026-01-10"}})
    csv_text = call(reports_api.report, "acme", "legal_review", "csv", who="exec", method="GET").body.decode()
    import csv as _csv
    rows = list(_csv.DictReader(io.StringIO(csv_text.lstrip("\ufeff"))))
    assert len(rows) == sum(len(c.requirements) for c in reg.catalogs.values())
    assert {r["reviewer_verdict"] for r in rows} == {""} and {r["reviewer_correction"] for r in rows} == {""}
    gdpr = [r for r in rows if r["framework"] == "gdpr"]
    assert gdpr[0]["catalog_checksum"] == cat.checksum and gdpr[0]["source"].startswith("https://")
    page = call(reports_api.report, "acme", "legal_review", "html", who="exec", method="GET").body.decode()
    assert "ΠΡΟΧΕΙΡΗ" in page and "ΔΕΝ αποτελεί πιστοποίηση" in page and cat.checksum in page
    assert "χρειάζεται νέος έλεγχος" in page and "Δεν έχει ελεγχθεί" in page
    assert "<script" not in page.lower()


def test_unknown_report_is_404(fake):
    assert status_of(reports_api.report, "acme", "secrets", "csv", who="exec", method="GET") == 404


def test_membership_is_managed_only_by_the_compliance_admin(fake, monkeypatch):
    """The DPO asks the admin to add the new legal counsel; the admin adds her, then removes a former auditor.
    Expected: DPO / executive cannot list, add or remove members (403); the admin can; an unknown e-mail is
    404; the last compliance admin cannot be removed (409); an invented role is rejected by the body model"""
    calls = []
    monkeypatch.setattr(store, "members", lambda tid: [{"user_id": 1, "role": "compliance_admin"}])
    monkeypatch.setattr(store, "grant", lambda tid, email, role, actor: calls.append(("grant", tid, email, role))
                        or email.endswith("@corp.gr"))
    monkeypatch.setattr(store, "revoke", lambda tid, uid, role, actor: {1: "last_admin", 99: "missing"}.get(uid, "ok"))
    new_member = members_api.Grant(email="legal@corp.gr", role="legal_reviewer")
    for who in ("dpo", "exec"):
        assert status_of(members_api.list_members, "acme", who=who, method="GET") == 403
        assert status_of(members_api.grant_member, "acme", new_member, who=who) == 403
        assert status_of(members_api.revoke_member, "acme", 5, "internal_auditor", who=who, method="DELETE") == 403
    assert call(members_api.list_members, "acme", who="admin", method="GET")["members"]
    assert call(members_api.grant_member, "acme", new_member, who="admin") == {"ok": True}
    assert calls == [("grant", 1, "legal@corp.gr", "legal_reviewer")]           # tenant from the path, not the body
    assert status_of(members_api.grant_member, "acme", members_api.Grant(email="x@gmail.com", role="dpo"),
                     who="admin") == 404
    assert call(members_api.revoke_member, "acme", 5, "internal_auditor", who="admin", method="DELETE") == {"ok": True}
    assert status_of(members_api.revoke_member, "acme", 1, "compliance_admin", who="admin", method="DELETE") == 409
    assert status_of(members_api.revoke_member, "acme", 99, "dpo", who="admin", method="DELETE") == 404
    with pytest.raises(pydantic.ValidationError):
        members_api.Grant(email="legal@corp.gr", role="owner")


def test_tenant_settings_accept_only_known_deadlines_registers_and_frameworks(fake, monkeypatch):
    """The admin shortens the internal DSR target and switches DORA on for a fintech client.
    Expected: valid settings saved; unknown deadline, out-of-range retention or a non-optional framework 422"""
    saved = []
    monkeypatch.setattr(store, "update_settings", lambda tid, data, actor: saved.append(data))
    deadline = next(d.key for r in registry.load().registers.values() if r.workflow for d in r.workflow.deadlines)
    good = members_api.Settings(deadlines={deadline: 48}, retention={"evidence": 3650}, enabled_optional=["dora"])
    assert call(members_api.update_settings, "acme", good, who="admin", method="PUT") == {"ok": True} and saved
    for bad in ({"deadlines": {"made_up": 24}}, {"deadlines": {deadline: 0}}, {"retention": {"evidence": 5}},
                {"retention": {"no_such_register": 365}}, {"enabled_optional": ["gdpr"]}):
        assert status_of(members_api.update_settings, "acme", members_api.Settings(**bad), who="admin",
                         method="PUT") == 422, bad
    assert status_of(members_api.update_settings, "acme", good, who="dpo", method="PUT") == 403



# ------------------------------------------------------------------------------------------ editing records
def test_record_edits_use_versions_and_respect_the_workflow(fake):
    """A record is edited only with the version the editor saw (two people saving at once: the second
    is told to reload); an approved record must go back to draft first; a retired one never changes;
    an unknown register or record is 404.
    Expected: 200 / 409 / 409 / 409 / 404 as commented"""
    rid = call(registers_api.create_record, "acme", "gdpr_processing", registers_api.RecordCreate(data=PROC), who="dpo")["id"]
    edit = registers_api.RecordUpdate(version=1, data={"retention": "7 έτη"})
    assert call(registers_api.update_record, "acme", rid, edit, who="dpo", method="PATCH") == {"ok": True}
    assert fake.records[rid]["version"] == 2
    assert status_of(registers_api.update_record, "acme", rid, edit, who="sec", method="PATCH") == 409       # stale version
    assert status_of(registers_api.update_record, "acme", rid, registers_api.RecordUpdate(version=2, data={"legal_basis": "6.9.z"}),
                     who="dpo", method="PATCH") == 422                                                            # not a legal basis
    assert status_of(registers_api.update_record, "acme", rid, edit, who="exec", method="PATCH") == 403
    fake.records[rid]["state"] = "approved"
    assert status_of(registers_api.update_record, "acme", rid, registers_api.RecordUpdate(version=2, data={"retention": "5 έτη"}),
                     who="dpo", method="PATCH") == 409                                                            # back to draft first
    fake.records[rid]["state"] = "retired"
    assert status_of(registers_api.update_record, "acme", rid, registers_api.RecordUpdate(version=2, data={"retention": "5 έτη"}),
                     who="dpo", method="PATCH") == 409                                                            # closed
    assert status_of(registers_api.update_record, "acme", 999, edit, who="dpo", method="PATCH") == 404
    assert status_of(registers_api.list_register, "acme", "no_such_register", method="GET") == 404


def test_transitions_hide_sensitive_records_and_lose_races(fake, monkeypatch):
    """Someone without the sensitive role cannot even learn that a DSR exists (404, as for a missing
    record); a transition that loses a race with another person's change is 409.
    Expected: 404 for the executive; 409 when the state moved in between; 404 for unknown"""
    data = {"title": "Αίτημα διαγραφής", "right": "erasure", "received_at": "2026-12-01T10:00:00Z", "requester_ref": "Ε. Π."}
    rid = call(registers_api.create_record, "acme", "gdpr_dsr", registers_api.RecordCreate(data=data), who="dpo")["id"]
    first = next(t.to for t in registers_api.catalogue().registers["gdpr_dsr"].workflow.transitions[fake.records[rid]["state"]])
    assert status_of(registers_api.transition, "acme", rid, registers_api.Move(to=first), who="exec") == 404
    assert status_of(registers_api.get_record, "acme", rid, who="exec", method="GET") == 404
    monkeypatch.setattr(store, "move_record", lambda *a: False)
    assert status_of(registers_api.transition, "acme", rid, registers_api.Move(to=first), who="dpo") == 409
    assert status_of(registers_api.transition, "acme", 999, registers_api.Move(to=first), who="dpo") == 404
