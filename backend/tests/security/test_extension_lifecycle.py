# ruff: noqa: F811
"""Extension identity routes (api/routes_extension.py): enrolment (rate-limited, one-time code),
rotation, central policy, admin codes / list / revoke; and incident actions (api/routes_admin.py)."""
import pytest

from security.test_api_endpoints import db, expect_status, req  # noqa: F401
from identity import installs
from core import limits
from api import deps, routes_admin, routes_extension, schemas
from core.database import TransitionError

INSTALL = {"id": 5, "install_uid": "abcdefghijklmnop1234", "team_label": "Finance", "created_by": "boss@company.gr",
           "expires_at": "2099-01-01T00:00:00Z", "revoked_at": None}


def enroll(code="ABCD-EFGH-JKLM-NPQR", ip="198.51.100.7"):
    r = req(path="/api/extension/enroll")
    r.scope["client"] = (ip, 5000)
    return routes_extension.extension_enroll(routes_extension.EnrollRequest(code=code, extension_version="2.7.0"), r)


def test_enrolment_returns_a_credential_once_and_is_rate_limited(monkeypatch):
    """A valid code gives this install its own credential and the policy; a used / wrong code is
    refused; an IP that keeps guessing is stopped. Expected: credential, 400, 429"""
    audits = []
    monkeypatch.setattr(limits, "enroll_rate", limits.TokenBucket(rate=3, per=900, burst=3))
    monkeypatch.setattr(installs, "audit", lambda *a: audits.append(a))
    monkeypatch.setattr(installs, "enroll", lambda code, v: (INSTALL, "ngx1.uid.secret") if code == "ABCD-EFGH-JKLM-NPQR" else None)
    out = enroll()
    assert out["credential"] == "ngx1.uid.secret" and out["policy"]["prompt_guard_required"] is True
    assert audits[0][1] == "INSTALL_ENROLLED"
    expect_status(lambda: enroll("ZZZZ-ZZZZ-ZZZZ-ZZZZ"), 400)
    enroll()
    expect_status(enroll, 429)
    assert enroll(ip="203.0.113.1")["credential"]                         # another IP is not affected


def test_rotation_and_policy(db, monkeypatch):
    client = deps.require_extension(req(headers={"Authorization": db.credential()}))
    monkeypatch.setattr(installs, "rotate", lambda iid, h: ("ngx1.uid.new", "2099-02-01"))
    assert routes_extension.extension_rotate(req(), client)["credential"] == "ngx1.uid.new"
    monkeypatch.setattr(installs, "rotate", lambda iid, h: None)
    expect_status(lambda: routes_extension.extension_rotate(req(), client), 409)
    policy = routes_extension.extension_policy(client)
    assert policy["user_can_disable"] is False and policy["fail_closed"] is True and policy["team_label"] == client.team


def test_admin_codes_list_and_revoke(monkeypatch):
    audits = []
    monkeypatch.setattr(routes_extension, "admin_actor", lambda r: ("boss@company.gr", 1))
    monkeypatch.setattr(installs, "audit", lambda *a: audits.append(a))
    monkeypatch.setattr(installs, "create_enrollment_code", lambda team, actor: ("ABCD-EFGH-JKLM-NPQR", __import__("datetime").datetime(2099, 1, 1)))
    out = routes_extension.admin_create_enroll_code(schemas.EnrollCodeRequest(team_label="Finance"), req())
    assert out["code"] == "ABCD-EFGH-JKLM-NPQR" and audits[-1][1] == "ENROLL_CODE_CREATED"
    monkeypatch.setattr(installs, "revoke", lambda iid, reason: {**INSTALL, "revoked_at": "now"} if iid == 5 else None)
    out = routes_extension.admin_revoke_install(5, routes_extension.RevokeRequest(reason="stolen laptop"), req())
    assert out["ok"] and audits[-1][1:] == ("INSTALL_REVOKED", INSTALL["install_uid"], "stolen laptop")
    expect_status(lambda: routes_extension.admin_revoke_install(9, routes_extension.RevokeRequest(), req()), 404)


# ------------------------------------------------------------------ incident actions
def action(monkeypatch, body, result=None, error=None, user=None):
    calls = []

    def transition(*args):
        calls.append(args)
        if error:
            raise error
        return result
    monkeypatch.setattr(routes_admin, "transition_incident", transition)
    monkeypatch.setattr(routes_admin, "session_user_from", lambda r: user)
    out = routes_admin.admin_incident_action(1, schemas.IncidentActionRequest(**body), req(), None)
    return out, calls


ROW = {"id": 1, "findings": [{"type": "AFM", "count": 1}], "status": "ACKNOWLEDGED"}


def test_incident_action_records_the_signed_in_admin_by_email(monkeypatch):
    """The analyst is the signed-in admin's e-mail, whatever the body says.
    Expected: transition called with the e-mail"""
    out, calls = action(monkeypatch, {"action": "ACKNOWLEDGE", "analyst": "someone else"}, ROW,
                        user={"email": "boss@company.gr", "display_name": "Boss"})
    assert calls[0][4] == "boss@company.gr" and out["incident"]["primary_category"] == "PERSONAL"


@pytest.mark.parametrize("case", [
    {"body": {"action": "RESOLVE", "analyst": "ab", "note": "long enough reason"}, "status": 422, "desc": "no category"},
    {"body": {"action": "RESOLVE", "analyst": "ab", "resolution_category": "FALSE_POSITIVE", "note": "short"},
     "status": 422, "desc": "reason too short"},
])
def test_resolve_needs_category_and_reason(monkeypatch, case):
    expect_status(lambda: action(monkeypatch, case["body"], ROW), case["status"])


def test_invalid_transition_and_missing_incident(monkeypatch):
    expect_status(lambda: action(monkeypatch, {"action": "ACKNOWLEDGE", "analyst": "ab"},
                                 error=TransitionError("RESOLVED is final")), 409)
    expect_status(lambda: action(monkeypatch, {"action": "ACKNOWLEDGE", "analyst": "ab"}, result=None), 404)
    # A database error is not turned into an HTTP error here: main.py's handler does that for every route.
    with pytest.raises(OSError):
        action(monkeypatch, {"action": "ACKNOWLEDGE", "analyst": "ab"}, error=OSError("db"))


def test_incident_detail_includes_the_reporting_install(monkeypatch):
    """Expected: install facts (no secrets) when the incident came from an extension; None otherwise"""
    inc = {"id": 1, "findings": [], "install_id": 5, "user_id": "team:Finance", "tool_name": "chatgpt",
           "action": "BLOCK", "status": "OPEN"}
    monkeypatch.setattr(routes_admin, "get_incident", lambda i: inc)
    monkeypatch.setattr(routes_admin, "get_incident_context", lambda x: ({"same_provider_24h": 0, "same_source_24h": 0,
                                                                          "same_source_open": 0}, "APPROVED"))
    monkeypatch.setattr(routes_admin, "get_incident_activity", lambda i: [])
    monkeypatch.setattr(routes_admin.honeytokens, "hits_for_incident", lambda i: [])
    monkeypatch.setattr(installs, "get_install", lambda iid: {"id": iid, "install_uid": "abc", "team_label": "Finance"})
    monkeypatch.setattr(routes_admin.compliance_store, "authorised_investigation", lambda i: None)
    assert routes_admin.admin_incident_detail(1, req())["install"]["install_uid"] == "abc"
    inc["install_id"] = None
    assert routes_admin.admin_incident_detail(1, req())["install"] is None
    monkeypatch.setattr(routes_admin, "get_incident", lambda i: None)
    expect_status(lambda: routes_admin.admin_incident_detail(2, req()), 404)


def test_a_persons_other_activity_needs_an_authorised_investigation(monkeypatch):
    """A DLP analyst opens incident 41 (Finance pasted IBANs into ChatGPT). Without an investigation the case
    shows the incident and provider context only; after legal + DPO approve investigation #7 for incident 41,
    the person's other incidents around it appear and the view is an audit event (ν. 4624/2019 art. 27).
    Expected: no same_source_* before; present with investigation_id after; event logged with both ids"""
    inc = {"id": 41, "findings": [{"type": "IBAN", "count": 3}], "install_id": None, "user_id": "team:Finance",
           "tool_name": "chatgpt", "action": "REDACT", "status": "OPEN"}
    monkeypatch.setattr(routes_admin, "get_incident", lambda i: inc)
    monkeypatch.setattr(routes_admin, "get_incident_context", lambda x: ({"same_provider_24h": 4, "same_source_24h": 6,
                                                                          "same_source_open": 2}, "APPROVED"))
    monkeypatch.setattr(routes_admin, "get_incident_activity", lambda i: [])
    monkeypatch.setattr(routes_admin.honeytokens, "hits_for_incident", lambda i: [])
    events = []
    monkeypatch.setattr(routes_admin.security_log, "event", lambda name, **kw: events.append((name, kw)))
    monkeypatch.setattr(routes_admin.compliance_store, "authorised_investigation", lambda i: None)
    case = routes_admin.admin_incident_detail(41, req())
    assert case["investigation_id"] is None and case["analysis"]["related"] == {"same_provider_24h": 4}
    assert events == []
    monkeypatch.setattr(routes_admin.compliance_store, "authorised_investigation", lambda i: 7 if i == 41 else None)
    case = routes_admin.admin_incident_detail(41, req())
    assert case["investigation_id"] == 7 and case["analysis"]["related"]["same_source_24h"] == 6
    assert events and events[0][0] == "investigation_context_viewed"
    assert events[0][1]["incident_id"] == 41 and events[0][1]["investigation_id"] == 7
