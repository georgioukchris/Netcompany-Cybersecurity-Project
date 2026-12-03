"""Pseudonymization (context split, consistency, restore) and the central DLP policy."""
from dlp.policy import evaluate_policy, rule_for
from dlp.pseudonymizer import CHAT_SEPARATOR, Vault, pseudonymize, restore, split_entities
from dlp.scanner import scan_prompt
from security.helpers import AFM


def chat_outgoing(messages):
    """Same algorithm as /api/chat: scan the joined context, pseudonymize per message."""
    combined = CHAT_SEPARATOR.join(messages)
    ents = [e for e in scan_prompt(combined)["entities"] if rule_for(e["type"]) in {"REDACT", "WARN_REDACT"}]
    vault = Vault()
    per = split_entities(ents, [len(m) for m in messages])
    return [pseudonymize(m, local, vault) for m, local in zip(messages, per, strict=True)], vault


def test_context_split_value_is_pseudonymized():
    """A value whose label is in the previous message is still hidden (old leak NG-08).
    Expected: account number not in outgoing text"""
    out, _ = chat_outgoing(["Ο αριθμός λογαριασμού του πελάτη είναι:", "0026.0123.45"])
    assert "0026.0123.45" not in "".join(out)


def test_same_value_same_token_across_messages():
    """The same ΑΦΜ gets the same pseudonym in every message of the conversation.
    Expected: one token used twice, value absent"""
    out, vault = chat_outgoing([f"ΑΦΜ {AFM}", f"ξανά ο ΑΦΜ {AFM}"])
    assert AFM not in "".join(out) and len(vault) == 1


def test_restore_only_known_tokens():
    """Restoring replaces only tokens issued in this vault; foreign tokens stay as they are.
    Expected: [AFM_001] restored, [AFM_009] untouched"""
    v = Vault()
    text = pseudonymize(f"ΑΦΜ {AFM}", [{"type": "AFM", "token_type": "AFM", "start": 4, "end": 13}], v)
    assert restore(text + " [AFM_009]", v) == f"ΑΦΜ {AFM} [AFM_009]"


def test_split_entities_clips_to_message_bounds():
    """Entity offsets of the joined text are mapped back to each message correctly.
    Expected: local offsets inside each message"""
    per = split_entities([{"type": "AFM", "start": 5, "end": 8}], [3, 5])
    assert per == [[], [{"type": "AFM", "start": 0, "end": 3}]]


def test_uninspectable_file_policy_is_block():
    """NO SCAN - NO SEND: an uninspectable file always maps to BLOCK.
    Expected: BLOCK"""
    assert evaluate_policy([{"type": "UNINSPECTABLE_FILE", "severity": "high", "count": 1}])["action"] == "BLOCK"


def test_obfuscation_policy_requires_confirmation():
    """Evasion signals require user confirmation.
    Expected: WARN"""
    assert evaluate_policy([{"type": "OBFUSCATED_TEXT", "severity": "high", "count": 1}])["action"] == "WARN"


def test_unknown_future_type_is_not_silently_allowed():
    """A finding type the policy does not know is warned, never allowed.
    Expected: WARN"""
    assert rule_for("SOMETHING_NEW") == "WARN"
