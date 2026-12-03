"""Policy as data against a real PostgreSQL: drafts with guardrails, what-if simulation on stored
incidents, canary for one team, activation, rollback (always a new version), every change in the
audit ledger, and the version recorded on each incident."""
import pytest

pytest.importorskip("psycopg")
from core import database
from observability import ledger
from dlp import policy_versions as pv
from dlp.policy import POLICY_RULES

pytestmark = pytest.mark.usefixtures("real_database")
ADMIN = "policy-admin@example.com"


@pytest.fixture(autouse=True)
def clean_versions():
    with database.get_connection() as conn:
        conn.execute("UPDATE policy_versions SET state = 'retired' WHERE state IN ('active', 'canary')")
    pv.invalidate()
    yield
    with database.get_connection() as conn:
        conn.execute("UPDATE policy_versions SET state = 'retired' WHERE state IN ('active', 'canary')")
    pv.invalidate()


def test_defaults_apply_without_an_active_version():
    rules, label = pv.effective("Finance")
    assert rules == POLICY_RULES and label.startswith("default-")


def test_guardrails_refuse_weaker_rules_for_protected_types():
    """Expected: credentials / card data / uninspectable files cannot go below BLOCK; unknown types or
    actions are refused; a stricter change is fine"""
    for bad in ({"API_SECRET": "WARN"}, {"CREDIT_CARD": "REDACT"}, {"UNINSPECTABLE_FILE": "ALLOW"},
                {"NOT_A_TYPE": "BLOCK"}, {"EMAIL": "MAYBE"}):
        with pytest.raises(pv.PolicyError):
            pv.create_draft(bad, None, "bad", ADMIN)
    with pytest.raises(pv.PolicyError):
        pv.create_draft({}, {"Finance": {"PASSWORD": "ALLOW"}}, "bad team override", ADMIN)
    assert pv.create_draft({"EMAIL": "BLOCK"}, None, "stricter", ADMIN)["rules"]["EMAIL"] == "BLOCK"


def test_simulation_counts_what_would_change():
    """Two stored incidents with EMAIL (REDACT today); a draft blocking EMAIL would change both.
    Expected: >= 2 REDACT->BLOCK, all stricter, EMAIL among the types behind it"""
    for _ in range(2):
        database.save_incident("team:SimTeam", "chatgpt", "REDACT", "HIGH", [{"type": "EMAIL", "count": 1}])
    draft = pv.create_draft({"EMAIL": "BLOCK"}, None, "what if", ADMIN)
    result = pv.simulate(draft["id"], days=1)
    assert result["transitions"].get("REDACT->BLOCK", 0) >= 2 and result["stricter"] >= 2
    assert "EMAIL" in result["types"]


def test_canary_applies_to_its_teams_only_then_activation_to_everyone():
    draft = pv.create_draft({"PHONE": "BLOCK"}, None, "canary", ADMIN)
    pv.start_canary(draft["id"], ["Canary"], ADMIN)
    assert pv.effective("Canary")[0]["PHONE"] == "BLOCK"
    assert pv.effective("Finance")[0]["PHONE"] == POLICY_RULES["PHONE"]
    pv.activate(draft["id"], ADMIN)
    assert pv.effective("Finance")[0]["PHONE"] == "BLOCK" and pv.effective(None)[1] == f"v{draft['id']}-{draft['fingerprint']}"


def test_team_override_and_only_drafts_change():
    draft = pv.create_draft({}, {"Legal": {"LEGAL_DOCUMENT": "ALLOW"}}, "Legal works with contracts", ADMIN)
    pv.activate(draft["id"], ADMIN)
    assert pv.effective("Legal")[0]["LEGAL_DOCUMENT"] == "ALLOW"
    assert pv.effective("Finance")[0]["LEGAL_DOCUMENT"] == POLICY_RULES["LEGAL_DOCUMENT"]
    with pytest.raises(pv.PolicyError):
        pv.update_draft(draft["id"], {"EMAIL": "BLOCK"}, None, ADMIN)


def test_rollback_is_a_new_version_and_everything_is_in_the_ledger():
    first = pv.create_draft({"PHONE": "WARN"}, None, "one", ADMIN)
    pv.activate(first["id"], ADMIN)
    second = pv.create_draft({"PHONE": "BLOCK"}, None, "two", ADMIN)
    pv.activate(second["id"], ADMIN)
    back = pv.rollback(first["id"], ADMIN)
    assert back["id"] > second["id"] and back["state"] == "active" and back["rules"]["PHONE"] == "WARN"
    assert pv.get(second["id"])["state"] == "retired"
    with database.get_connection() as conn:
        actions = [r["action"] for r in conn.execute(
            "SELECT action FROM audit_ledger WHERE target_ref = %s ORDER BY seq", (f"policy:v{back['id']}",)).fetchall()]
        assert actions == ["POLICY_DRAFT", "POLICY_ACTIVE"]
        assert ledger.verify(conn)["ok"]


def test_incident_records_the_version_that_decided_it(api):
    """End to end through the decision pipeline. Expected: the incident row holds the version label"""
    from api import services
    draft = pv.create_draft({"EMAIL": "BLOCK"}, None, "e2e", ADMIN)
    pv.activate(draft["id"], ADMIN)
    _, policy, allowed, _, incident = services.policy_check("γράψε στο maria.p@example-test.gr", "team:E2E", "chatgpt",
                                                            False, team="E2E")
    assert policy["action"] == "BLOCK" and not allowed
    assert incident["policy_version"] == f"v{draft['id']}-{draft['fingerprint']}"


def test_admin_api_flow(api):
    admin = api.admin()
    r = admin.post("/api/admin/policy/versions", json={"changes": {"PHONE": "BLOCK"}, "note": "api"})
    assert r.status_code == 200, r.text
    vid = r.json()["id"]
    assert admin.post("/api/admin/policy/versions", json={"changes": {"PASSWORD": "ALLOW"}}).status_code == 422
    assert admin.get(f"/api/admin/policy/versions/{vid}/simulate", params={"days": 7}).status_code == 200
    assert admin.post(f"/api/admin/policy/versions/{vid}/canary", json={"teams": ["Ops"]}).json()["state"] == "canary"
    assert admin.post(f"/api/admin/policy/versions/{vid}/activate").json()["state"] == "active"
    listed = admin.get("/api/admin/policy/versions").json()
    assert listed["in_force"].startswith(f"v{vid}-")
    assert admin.post("/api/admin/policy/versions/999999/activate").status_code == 404
