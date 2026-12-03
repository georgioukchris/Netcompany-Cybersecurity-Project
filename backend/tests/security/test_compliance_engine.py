"""Regulatory Compliance Engine: registries, applicability, status rules, records, evidence chain, reports.
Pure logic, no database (tests/integration/test_compliance_db.py covers the store)."""
import os
from datetime import UTC, datetime, timedelta

import pytest

os.environ.setdefault("DATA_ENCRYPTION_KEY", "k" * 48)

from compliance import assessment, collectors, conditions, evidence, records, registry, reports
from compliance.assessment import RuleError
from compliance.model import (DPO, EXECUTIVE, INTERNAL_AUDITOR, LEGAL_REVIEWER, PERMISSIONS, ROLES,
                              SECURITY_OFFICER, SENSITIVE, VERIFY, permissions_of)
from security.helpers import each

REG = registry.load()
NOW = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)


# ------------------------------------------------------------------------------------------ registries
def test_every_framework_has_catalog_requirements_and_registers():
    assert set(REG.frameworks) == {"gdpr", "gr_employee_privacy", "eprivacy", "nis2", "ai_act", "cra", "dora"}
    for fw in REG.frameworks:
        assert REG.requirements_of(fw), fw
        assert REG.frameworks[fw].registers, fw


def test_every_requirement_has_the_mandatory_metadata_and_a_control():
    for rid, req in REG.requirements.items():
        for key in ("article", "description", "source", "effective_date", "application_date", "version", "framework"):
            assert req.get(key), (rid, key)
        assert req["source"].startswith("https://")
        assert req["controls"], f"{rid} has no control"


def test_catalogs_are_drafts_until_reviewed_and_versioned():
    for cat in REG.catalogs.values():
        assert cat.version and len(cat.checksum) == 64
        assert cat.review_status == "draft", "AI-prepared interpretations are never published as reviewed"


def test_control_collectors_exist():
    for ctl in REG.controls.values():
        if ctl.get("collector"):
            assert ctl["collector"] in collectors.COLLECTORS


def test_inconsistent_catalog_is_refused(tmp_path):
    import json
    import shutil
    for f in registry.CATALOG_DIR.iterdir():
        shutil.copy(f, tmp_path / f.name)
    data = json.loads((tmp_path / "controls.json").read_text())
    data["controls"][0]["requirements"].append("GDPR-999")
    (tmp_path / "controls.json").write_text(json.dumps(data))
    with pytest.raises(registry.CatalogError):
        registry.build(catalog_dir=tmp_path)


def test_ai_act_timeline_reflects_the_omnibus():
    dates = dict(REG.frameworks["ai_act"].timeline)
    assert "2027-12-02" in dates and "2028-08-02" in dates
    assert REG.requirements["AIA-6"]["application_date"] == "2027-12-02"


# ------------------------------------------------------------------------------------------ conditions
def test_conditions_explain_and_keep_unknown_unknown():
    cond = {"all": [{"fact": "a", "eq": True}, {"any": [{"fact": "b", "in": ["x"]}, {"fact": "c", "gte": 50}]}]}
    assert conditions.evaluate(cond, {"a": True, "b": "x"})[0] is True
    assert conditions.evaluate(cond, {"a": False})[0] is False
    result, reasons = conditions.evaluate(cond, {"a": True})
    assert result is None and any("δεν έχει απαντηθεί" in r for r in reasons)
    assert conditions.facts_used(cond) == {"a", "b", "c"}


def test_applicability_is_proposed_never_assumed():
    empty = assessment.propose_applicability(REG, {})
    assert all(a.result is None for a in empty.values()), "no answers = no decision"
    facts = {"processes_personal_data": True, "established_in_eu": True, "employees_in_greece": True,
             "monitors_employee_ai_use": True, "financial_entity": False, "nis2_sector": "none", "size_class": "small",
             "nis2_designated": False, "nis2_public_admin": False}
    p = assessment.propose_applicability(REG, facts)
    assert p["gdpr"].result is True and p["gr_employee_privacy"].result is True
    assert p["dora"].result is False and p["nis2"].result is False
    assert REG.frameworks["dora"].optional


def test_employee_module_follows_gdpr():
    p = assessment.propose_applicability(REG, {"processes_personal_data": False, "employees_in_greece": True,
                                                "established_in_eu": True})
    assert p["gr_employee_privacy"].result is False


def test_requirement_conditions():
    req = REG.requirements["GDPR-37"]
    labels = REG.fact_labels()
    assert assessment.requirement_applies(req, {"public_authority": False, "large_scale_monitoring": False,
                                               "large_scale_special": False}, labels)[0] is False
    assert assessment.requirement_applies(req, {"public_authority": True}, labels)[0] is True


# ------------------------------------------------------------------------------------------ status rules
EV = [{"author_id": 1, "reviewer_id": 2, "expires_at": None}]


def test_verified_needs_evidence_and_a_verifier():
    perms = permissions_of({INTERNAL_AUDITOR})
    with pytest.raises(RuleError):
        assessment.check_status_change("VERIFIED", permissions=perms, note="", verified_evidence=[], actor_id=3)
    with pytest.raises(RuleError) as exc:
        assessment.check_status_change("VERIFIED", permissions=permissions_of({SECURITY_OFFICER}), note="",
                                       verified_evidence=EV, actor_id=3)
    assert exc.value.forbidden
    assessment.check_status_change("VERIFIED", permissions=perms, note="", verified_evidence=EV, actor_id=3)


def test_verified_refuses_expired_or_own_evidence():
    perms = permissions_of({INTERNAL_AUDITOR})
    expired = [{"author_id": 1, "expires_at": (NOW - timedelta(days=1)).isoformat()}]
    with pytest.raises(RuleError):
        assessment.check_status_change("VERIFIED", permissions=perms, note="", verified_evidence=expired, actor_id=3)
    with pytest.raises(RuleError):
        assessment.check_status_change("VERIFIED", permissions=perms, note="", verified_evidence=EV, actor_id=1)


def test_not_applicable_is_a_justified_legal_decision():
    with pytest.raises(RuleError):
        assessment.check_status_change("NOT_APPLICABLE", permissions=permissions_of({SECURITY_OFFICER}),
                                       note="x" * 40, verified_evidence=[], actor_id=1)
    with pytest.raises(RuleError):
        assessment.check_status_change("NOT_APPLICABLE", permissions=permissions_of({LEGAL_REVIEWER}),
                                       note="short", verified_evidence=[], actor_id=1)
    assessment.check_status_change("NOT_APPLICABLE", permissions=permissions_of({LEGAL_REVIEWER}),
                                   note="Δεν διαβιβάζονται δεδομένα εκτός ΕΟΧ (βλ. μητρώο).", verified_evidence=[], actor_id=1)


def test_derived_or_unknown_statuses_cannot_be_set():
    def check(status):
        with pytest.raises(RuleError):
            assessment.check_status_change(status, permissions=PERMISSIONS["compliance_admin"], note="", verified_evidence=EV,
                                           actor_id=9)
    each(["EXPIRED", "REQUIRES_REVIEW", "COMPLIANT"], check)


def test_executive_cannot_change_anything():
    with pytest.raises(RuleError):
        assessment.check_status_change("IN_PROGRESS", permissions=permissions_of({EXECUTIVE}), note="",
                                       verified_evidence=[], actor_id=1)


def test_effective_status_expired_and_requires_review():
    req = {"version": 1}
    assert assessment.effective_status(None, req, []) == "NOT_ASSESSED"
    stored = {"status": "VERIFIED", "requirement_version": 1}
    assert assessment.effective_status(stored, req, EV, NOW) == "VERIFIED"
    old = [{"expires_at": (NOW - timedelta(days=1)).isoformat()}]
    assert assessment.effective_status(stored, req, old, NOW) == "EXPIRED"
    assert assessment.effective_status(stored, {"version": 2}, EV, NOW) == "REQUIRES_REVIEW"


def test_evidence_four_eyes():
    with pytest.raises(RuleError):
        assessment.check_evidence_verification(evidence={"author_id": 5}, actor_id=5, permissions=permissions_of({DPO}))
    with pytest.raises(RuleError):
        assessment.check_evidence_verification(evidence={"author_id": 5}, actor_id=6, permissions=permissions_of({SECURITY_OFFICER}))
    assessment.check_evidence_verification(evidence={"author_id": 5}, actor_id=6, permissions=permissions_of({DPO}))


def test_gap_analysis_and_summary_never_claim_compliance():
    rows = [{"id": "A", "status": "VERIFIED", "risk": "HIGH"}, {"id": "B", "status": "GAP_IDENTIFIED", "risk": "LOW"},
            {"id": "C", "status": "NOT_ASSESSED", "risk": "CRITICAL"}, {"id": "D", "status": "NOT_APPLICABLE"}]
    assert [g["id"] for g in assessment.gap_analysis(rows)] == ["C", "B"]
    s = assessment.summarize(rows)
    assert s["applicable"] == 3 and s["progress_pct"] == 33 and "compliant" not in s


def test_every_role_can_view_and_only_some_verify():
    assert set(PERMISSIONS) == set(ROLES)
    assert all("view" in p for p in PERMISSIONS.values())
    assert VERIFY not in PERMISSIONS["security_officer"] and VERIFY not in PERMISSIONS["executive_readonly"]
    assert SENSITIVE not in PERMISSIONS["executive_readonly"] and SENSITIVE not in PERMISSIONS["internal_auditor"]


# ------------------------------------------------------------------------------------------ records
def test_records_reject_unknown_fields_and_bad_types():
    spec = REG.registers["gdpr_processing"]
    with pytest.raises(RuleError):
        records.validate(spec, {"title": "x", "is_admin": True}, partial=True)
    with pytest.raises(RuleError):
        records.validate(spec, {"title": "x"})                       # required fields missing
    with pytest.raises(RuleError):
        records.validate(spec, {"legal_basis": "6.1.z"}, partial=True)
    ok = records.validate(spec, {"title": " HR ", "role": "controller", "purposes": "μισθοδοσία", "subjects": "εργαζόμενοι",
                                 "data_categories": "ταυτότητα", "legal_basis": "6.1.c",
                                 "legal_basis_reason": "εργατική νομοθεσία", "retention": "10 έτη"})
    assert ok["title"] == "HR"


def test_employee_profiling_purposes_cannot_be_registered():
    def check(purpose):
        spec = REG.registers["gr_monitoring_purposes"]
        with pytest.raises(RuleError, match="δεν υποστηρίζεται"):
            records.validate(spec, {"category": purpose}, partial=True)
    each(["employee_performance_evaluation", "behavioral_profiling", "productivity_scoring",
                                         "automated_employment_decision"], check)


def test_personal_fields_are_encrypted_and_masked():
    spec = REG.registers["gdpr_dsr"]
    sealed = records.seal(spec, 7, {"title": "Αίτημα", "requester_ref": "Μαρία Π."})
    assert "Μαρία" not in str(sealed) and sealed["requester_ref"].startswith(records.ENC_PREFIX)
    assert records.unseal(spec, 7, sealed, permissions_of({DPO}))["requester_ref"] == "Μαρία Π."
    assert records.unseal(spec, 7, sealed, permissions_of({EXECUTIVE}))["requester_ref"] == records.MASK
    assert records.unseal(spec, 8, sealed, permissions_of({DPO}))["requester_ref"] == records.MASK   # other tenant
    assert not records.can_read(spec, permissions_of({EXECUTIVE}))


def test_workflow_transitions_and_four_eyes():
    spec = REG.registers["gr_investigations"]
    rec = {"state": "requested", "created_by": 1}
    with pytest.raises(RuleError):
        records.check_transition(spec, rec, "authorized", actor_id=1, permissions=permissions_of({DPO}))   # own request
    with pytest.raises(RuleError):
        records.check_transition(spec, rec, "authorized", actor_id=2, permissions=permissions_of({SECURITY_OFFICER}))
    records.check_transition(spec, rec, "authorized", actor_id=2, permissions=permissions_of({DPO}))
    with pytest.raises(RuleError):
        records.check_transition(spec, rec, "closed", actor_id=2, permissions=permissions_of({DPO}))      # skip a step


def test_breach_deadline_is_72_hours_and_configurable():
    spec = REG.registers["gdpr_breach"]
    rec = {"state": "assessing", "data": {"detected_at": (NOW - timedelta(hours=80)).isoformat()}}
    [d] = records.deadlines(spec, rec, now=NOW)
    assert d["hours"] == 72 and d["overdue"] and d["source"].startswith("GDPR")
    [d] = records.deadlines(spec, rec, {"breach_dpa": 96}, now=NOW)
    assert d["hours"] == 96 and not d["overdue"] and d["configured"]


def test_nis2_reporting_stages():
    spec = REG.registers["nis2_incidents"]
    hours = {d.key: d.hours for d in spec.workflow.deadlines}
    assert hours == {"nis2_early_warning": 24, "nis2_notification": 72, "nis2_final": 72 + 720}


# ------------------------------------------------------------------------------------------ evidence
def _chain(n):
    versions, prev = [], evidence.GENESIS
    for i in range(1, n + 1):
        body = {"summary": f"v{i}"}
        at = NOW + timedelta(minutes=i)
        ch = evidence.chain_hash(prev, tenant_id=1, evidence_id=9, version=i, body_hash=evidence.content_hash(body),
                                 author_id=3, created_at=at)
        versions.append({"version": i, "body": body, "content_hash": evidence.content_hash(body), "prev_hash": prev,
                         "chain_hash": ch, "created_by": 3, "created_at": at})
        prev = ch
    return versions


def test_evidence_chain_verifies_and_detects_tampering():
    chain = _chain(3)
    assert evidence.verify_chain(1, 9, chain)["ok"]
    chain[1]["body"] = {"summary": "edited"}
    assert "αλλοιωμένο" in evidence.verify_chain(1, 9, chain)["problem"]
    assert not evidence.verify_chain(1, 9, _chain(3)[::2])["ok"]          # a version removed
    assert not evidence.verify_chain(2, 9, _chain(3))["ok"]               # moved to another tenant


def test_evidence_body_is_minimal():
    with pytest.raises(ValueError):
        evidence.clean_body({"summary": ""})
    with pytest.raises(ValueError):
        evidence.clean_body({"summary": "x", "reference": "<script>"})
    assert evidence.clean_body({"summary": "ok", "file_sha256": "A" * 64, "content": "secret"}) == \
        {"summary": "ok", "file_sha256": "a" * 64}


# ------------------------------------------------------------------------------------------ reports
def test_csv_injection_is_neutralised():
    out = reports.to_csv(["a"], [{"a": "=HYPERLINK(\"x\")"}, {"a": "+1"}, {"a": "ok"}])
    assert "'=HYPERLINK" in out and "'+1" in out


def test_html_report_escapes_and_disclaims():
    page = reports.to_html("T", "<b>tenant</b>", "now", {"risks": [{"id": "<script>x</script>", "title": "t"}]})
    assert "<script>x" not in page and "&lt;script&gt;" in page
    assert "ΔΕΝ αποτελεί πιστοποίηση" in page and "<script" not in page.replace("&lt;script", "")


def test_sbom_collector_lists_installed_packages():
    sbom = collectors.collect("sbom")["data"]
    assert sbom["bomFormat"] == "CycloneDX" and sbom["components"]
    assert all(c["purl"].startswith("pkg:pypi/") for c in sbom["components"])


def test_deadlines_stay_open_until_met():
    spec = REG.registers["gdpr_dsr"]
    rec = {"state": "received", "data": {"received_at": NOW.isoformat()}}
    assert [d["key"] for d in records.deadlines(spec, rec, now=NOW)] == ["dsr_response"]
    rec["state"] = "extended"
    assert [d["key"] for d in records.deadlines(spec, rec, now=NOW)] == ["dsr_response_extended"]
    rec["state"] = "completed"
    assert records.deadlines(spec, rec, now=NOW) == []
    nis = REG.registers["nis2_incidents"]
    inc = {"state": "assessing", "data": {"aware_at": NOW.isoformat()}}
    assert {d["key"] for d in records.deadlines(nis, inc, now=NOW)} == {"nis2_early_warning", "nis2_notification", "nis2_final"}
    inc["state"] = "notified"
    assert [d["key"] for d in records.deadlines(nis, inc, now=NOW)] == ["nis2_final"]


def test_applicability_conditions_on_a_realistic_profile():
    """A 120-person Greek software company, not in a NIS2 sector, sells a product with an AI feature.
    Expected: each operator answers as written; an unanswered fact is UNKNOWN, never yes / no; a broken
    condition is an error, not a silent "applies\""""
    facts = {"employees": 120, "nis2_sector": "none", "sells_products": True, "established_in_eu": True,
             "uses_ai": "provider", "financial_entity": False, "turnover_m": None}
    def check(cond, expected):
        assert conditions.evaluate(cond, facts)[0] is expected
    each([
        ({"fact": "employees", "gte": 50}, True),
        ({"fact": "employees", "lte": 49}, False),
        ({"fact": "nis2_sector", "in": ["annex1", "annex2"]}, False),
        ({"fact": "nis2_sector", "ne": "none"}, False),
        ({"fact": "uses_ai", "eq": "provider"}, True),
        ({"fact": "financial_entity", "truthy": False}, True),
        ({"fact": "turnover_m", "gte": 10}, None),                                    # unanswered
        ({"not": {"fact": "turnover_m", "gte": 10}}, None),
        ({"not": {"fact": "financial_entity", "eq": True}}, True),
        ({"any": [{"fact": "turnover_m", "gte": 10}, {"fact": "employees", "gte": 50}]}, True),
        ({"any": [{"fact": "turnover_m", "gte": 10}, {"fact": "employees", "gte": 250}]}, None),
        ({"any": [{"fact": "employees", "gte": 250}, {"fact": "nis2_sector", "eq": "annex1"}]}, False),
        ({"all": [{"fact": "sells_products", "eq": True}, {"fact": "turnover_m", "gte": 10}]}, None),
        (False, False),
    ], check)
    _, reasons = conditions.evaluate({"fact": "employees", "gte": 50}, facts, {"employees": "Εργαζόμενοι"})
    assert reasons == ["«Εργαζόμενοι» = 120 → ισχύει"]
    for broken in ({"fact": "employees"}, {"maybe": []}, "yes"):
        with pytest.raises(ValueError):
            conditions.evaluate(broken, facts)
    assert conditions.facts_used({"not": {"any": [{"fact": "a", "eq": 1}, {"fact": "b", "eq": 2}]}}) == {"a", "b"}


def test_register_forms_accept_what_people_type_and_reject_mistakes():
    """Every field type of the real registers, with typical input: dates from a date picker, a breach time
    with or without zone, a count of affected people, a link to the notification, yes/no answers.
    Expected: valid input normalised (ISO dates, UTC, trimmed); mistakes refused with the field's name"""
    from compliance import records
    reg = registry.load()
    by_type = {}
    for spec in reg.registers.values():
        for f in spec.fields:
            by_type.setdefault(f.type, (spec, f))
    ok_cases = {"date": ("2026-11-30", "2026-11-30"), "datetime": ("2026-12-01T09:00", "2026-12-01T09:00:00+00:00"),
                "int": (340, 340), "bool": (True, True), "url": ("  https://www.dpa.gr/el/notification  ", "https://www.dpa.gr/el/notification"),
                "text": ("  Λάθος αποστολή email  ", "Λάθος αποστολή email")}
    bad_cases = {"date": "30/11/2026", "datetime": "αύριο το πρωί", "int": -5, "bool": "ναι", "url": "javascript:alert(1)",
                 "text": 42}
    def check(ftype):
        _, f = by_type[ftype]
        given, expected = ok_cases[ftype]
        assert records._coerce(f, given) == expected
        with pytest.raises(RuleError) as exc:
            records._coerce(f, bad_cases[ftype])
        assert f.label in str(exc.value)
    each([t for t in ok_cases if t in by_type], check)
    assert records._coerce(by_type["datetime"][1], "2026-12-01T11:00+02:00") == "2026-12-01T09:00:00+00:00"
    with pytest.raises(RuleError):
        records._coerce(by_type["int"][1], True)                    # a checkbox value is not a number
    spec, f = by_type["text"]
    with pytest.raises(RuleError):
        records._coerce(f, "x" * (f.max_length + 1))
