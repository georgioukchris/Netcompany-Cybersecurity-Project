# ruff: noqa: F811  (pytest fixture imported by name)
"""One policy everywhere (audit finding DLP-01, docs/security/AUDIT_2026-12.md).

The DLP rules of the policy version in force (Admin Console → policy versions, canary / team
overrides) must decide EVERY step of a request, not only the main verdict: the "safe version"
offered after a BLOCK, the check of the AI's answer in the Secure AI Chat, the settings-page dry
run and the pseudonym types the extension may apply from its vault. Before 2.7.x these steps used
the built-in defaults, so a stricter (or looser) published policy was silently ignored there."""
import pytest

from security.test_api_endpoints import db, req  # noqa: F401  (first: installs the FastAPI shim when needed)
import policy_versions
import safe_rewrite
from api import routes_scan, routes_shadow, schemas
from api.deps import require_extension, require_scan_client
from policy import POLICY_RULES
from scanner import scan_prompt
from security.helpers import AFM, OPENAI


def use_policy(monkeypatch, **changes):
    """Publish (in memory) a policy version that differs from the defaults."""
    rules = {**POLICY_RULES, **changes}
    monkeypatch.setattr(policy_versions, "effective", lambda team=None: (dict(rules), "v9-test"))
    return rules


def test_safe_rewrite_removes_what_the_given_policy_blocks():
    """Unit: build_safe_rewrite takes the rules in force.
    Expected: with AFM=BLOCK the AFM is removed too, and the re-scan is judged by the same rules"""
    rules = {**POLICY_RULES, "AFM": "BLOCK"}
    text = f"ΑΦΜ: {AFM} και key {OPENAI}"
    rw = safe_rewrite.build_safe_rewrite(text, scan_prompt(text)["entities"], scan_prompt, rules)
    assert rw is not None
    assert AFM not in rw["text"] and OPENAI not in rw["text"]
    assert {r["type"] for r in rw["removed"]} == {"AFM", "API_SECRET"}
    # Without rules: the catalogue defaults (AFM is REDACT, so it stays for pseudonymisation).
    rw_default = safe_rewrite.build_safe_rewrite(text, scan_prompt(text)["entities"], scan_prompt)
    assert AFM in rw_default["text"] and OPENAI not in rw_default["text"]


def test_scan_offers_a_rewrite_that_the_active_policy_accepts(db, monkeypatch):
    """/api/scan after a BLOCK: the offered safe version must pass the policy in force.
    Expected: AFM (BLOCK in the active version) is not in the offer; action_after is not BLOCK"""
    use_policy(monkeypatch, AFM="BLOCK")
    client = require_scan_client(req(cookie="good-session"))
    out = routes_scan.scan(schemas.ScanRequest(prompt=f"ΑΦΜ: {AFM} — key {OPENAI}"), req(cookie="good-session"), client)
    assert out["action"] == "BLOCK"
    rw = out["safe_rewrite"]
    assert rw is not None and AFM not in rw["text"] and OPENAI not in rw["text"]
    assert rw["action_after"] != "BLOCK"


def test_chat_answer_is_judged_by_the_active_policy(db, monkeypatch):
    """Secure AI Chat: an e-mail the AI produces is BLOCK under the active policy (default: REDACT).
    Expected: the answer is withheld, not merely masked by the default rule"""
    use_policy(monkeypatch, EMAIL="BLOCK")
    monkeypatch.setattr(routes_scan, "ai_chat", lambda *a: "Γράψε στο leak.target@example.org για λεπτομέρειες.")
    body = schemas.ChatRequest(messages=[{"role": "user", "content": "Ποιον να ρωτήσω για το έργο;"}])
    out = routes_scan.chat(body, req(path="/api/chat", cookie="good-session"))
    assert out["status"] == "ok"
    assert "leak.target@example.org" not in out["reply"]
    assert "αποκλείστηκε" in out["reply"]


def test_chat_rewrite_uses_the_active_policy(db, monkeypatch):
    """Secure AI Chat after a BLOCK: earlier messages are checked with the rules in force.
    Expected: no rewrite is offered when an EARLIER message holds a value the active policy blocks"""
    use_policy(monkeypatch, AFM="BLOCK")
    monkeypatch.setattr(routes_scan, "ai_chat", lambda *a: "x")
    body = schemas.ChatRequest(messages=[{"role": "user", "content": f"ΑΦΜ: {AFM}"},
                                         {"role": "user", "content": f"key {OPENAI}"}])
    out = routes_scan.chat(body, req(path="/api/chat", cookie="good-session"))
    assert out["status"] == "blocked" and out["safe_rewrite"] is None


@pytest.mark.parametrize("case", [
    {"desc": "type made REDACT by the policy is offered", "change": {"PERSON_NAME": "REDACT"}, "has": "PERSON"},
    {"desc": "type made ALLOW by the policy is not offered", "change": {"EMAIL": "ALLOW"}, "lacks": "EMAIL"},
])
def test_extension_vault_types_follow_the_active_policy(db, monkeypatch, case):
    """redact_token_types (pseudonyms the extension may apply from its vault) come from the policy in force.
    Expected: the list follows the published rules"""
    use_policy(monkeypatch, **case["change"])
    client = require_extension(req(headers={"Authorization": db.credential()}))
    out = routes_shadow.shadow_scan_prompt(schemas.ShadowPromptScanRequest(prompt="γεια σου", provider_key="chatgpt"),
                                           req(), client)
    types = set(out["redact_token_types"])
    if "has" in case:
        assert case["has"] in types
    else:
        assert case["lacks"] not in types


def test_policy_preview_rewrite_uses_the_active_policy(db, monkeypatch):
    """The extension settings page dry run offers the same safe version a real send would.
    Expected: AFM (BLOCK in the active version) is removed from the offer"""
    use_policy(monkeypatch, AFM="BLOCK")
    client = require_extension(req(headers={"Authorization": db.credential()}))
    out = routes_shadow.shadow_policy_preview(routes_shadow.PolicyPreviewRequest(prompt=f"ΑΦΜ: {AFM} key {OPENAI}"),
                                              req(), client)
    assert out["action"] == "BLOCK" and out["policy_version"] == "v9-test"
    assert out["safe_rewrite"] is not None and AFM not in out["safe_rewrite"]["text"]
