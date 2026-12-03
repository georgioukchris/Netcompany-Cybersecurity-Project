"""End-to-end decisions on realistic workplace prompts (data/realistic_prompts.json): letters to the tax
office, payment tables, deploy scripts, HR requests, medical summaries, NDAs, and everyday prompts that must
pass untouched. For each: the policy action, the finding types, and that every listed value is hidden from
the AI (redacted text and reversible pseudonyms both)."""
import json
from pathlib import Path

from dlp.policy import evaluate_policy
from dlp.pseudonymizer import Vault, pseudonymize, restore
from dlp.scanner import scan_prompt
from security.helpers import each

CASES = json.loads((Path(__file__).parent / "data" / "realistic_prompts.json").read_text(encoding="utf-8"))["cases"]


def test_decision_and_finding_types():
    def check(case):
        result = scan_prompt(case["text"])
        assert evaluate_policy(result["findings"])["action"] == case["action"]
        assert sorted(f["type"] for f in result["findings"]) == case["types"]
    each(CASES, check, label=lambda c: c["text"][:60])


def test_listed_values_never_reach_the_ai_and_come_back_exactly():
    def check(case):
        result = scan_prompt(case["text"])
        vault = Vault()
        masked = pseudonymize(case["text"], result["entities"], vault)
        for value in case["hidden"]:
            assert value not in result["redacted_prompt"] and value not in masked, value
        assert restore(masked, vault) == case["text"]
    each(CASES, check, label=lambda c: c["text"][:60])


def test_everyday_prompts_pass_untouched():
    everyday = [c for c in CASES if c["action"] == "ALLOW"]
    assert len(everyday) >= 4 and all(c["types"] == [] for c in everyday)
