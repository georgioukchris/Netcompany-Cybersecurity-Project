# ruff: noqa: F811  (pytest fixture imported by name)
"""The decision pipeline (api/services.py): signal -> decide -> effect stages, and the decision receipt
stored with every incident (stage names, types and rules only; never the text or the values)."""
from security.test_api_endpoints import db  # noqa: F401
from api import services
from dlp import policy_versions

SECRET_TEXT = "ΑΦΜ: 094014201 και IBAN GR16 0110 1250 0000 0001 2300 695"


def test_receipt_explains_the_decision_without_values(db):
    """Expected: scanner and policy lines; the policy version; the receipt is stored with the incident;
    no value from the text appears anywhere in it"""
    scan, policy, *_ = services.policy_check(SECRET_TEXT, "team:IT", "chatgpt", False)
    receipt = scan["decision"]
    stages = [line["stage"] for line in receipt]
    assert stages[0] == "scanner" and "policy" in stages
    by_stage = {line["stage"]: line for line in receipt}
    assert {"AFM", "IBAN"} <= set(by_stage["scanner"]["types"])
    assert by_stage["policy"]["policy_version"] == policy_versions.effective(None)[1]
    assert by_stage["policy"]["action"] == policy["action"]
    assert db.incidents[-1]["decision"] == receipt
    flat = repr(receipt)
    for value in ("094014201", "GR16", "0110"):
        assert value not in flat


def test_stages_that_change_the_outcome_are_on_the_receipt(db):
    """Expected: the Shadow AI stage adds UNAPPROVED_AI_TOOL and says so; an image that would need
    pseudonyms is blocked by the image stage, with its reason"""
    scan, policy, *_ = services.policy_check("γεια σου", "team:IT", "deepseek", False, unapproved_tool=True)
    assert {"stage": "shadow_ai", "added": "UNAPPROVED_AI_TOOL", "count": 1} in scan["decision"]
    assert policy["action"] == "BLOCK"
    scan, policy, *_ = services.policy_check("ΑΦΜ: 094014201", "team:IT", "chatgpt", False, image=True)
    assert policy["action"] == "BLOCK" and any(line["stage"] == "image" for line in scan["decision"])


def test_a_new_stage_is_one_function(db, monkeypatch):
    """Extensibility: a stage added to SIGNALS takes part in the decision with no other change.
    Expected: its finding decides (BLOCK) and it is on the receipt"""
    def stage_demo(d):
        d.add_finding("demo", {"type": "PRIVATE_KEY", "severity": "critical", "count": 1})

    monkeypatch.setattr(services, "SIGNALS", [*services.SIGNALS, stage_demo])
    scan, policy, allowed, *_ = services.policy_check("καλημέρα", "team:IT", "chatgpt", False)
    assert policy["action"] == "BLOCK" and not allowed
    assert {"stage": "demo", "added": "PRIVATE_KEY", "count": 1} in scan["decision"]
