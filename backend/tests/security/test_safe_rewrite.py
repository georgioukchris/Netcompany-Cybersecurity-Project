"""Smart BLOCK: the safe rewrite removes every forbidden value, is re-scanned, and is offered
only when it is no longer BLOCK. It never leaks the removed values."""

from dlp.policy import evaluate_policy
from dlp.safe_rewrite import build_safe_rewrite, placeholder
from dlp.scanner import scan_prompt
from security.helpers import AFM, CARD, OPENAI, each


def rewrite(text):
    return build_safe_rewrite(text, scan_prompt(text)["entities"], scan_prompt)


def test_rewrite_removes_secret_and_is_no_longer_blocked():
    """A blocked prompt gets a safe version without the secret, verified by a new scan.
    Expected: offer exists, secret absent, re-scan not BLOCK"""
    def check(case):
        rw = rewrite(case["text"])
        assert rw is not None
        assert case["secret"] not in rw["text"]
        assert evaluate_policy(scan_prompt(rw["text"])["findings"])["action"] != "BLOCK"
        assert rw["action_after"] != "BLOCK"
    each([
        {"desc": "API key in a debugging question", "text": f"Γιατί αποτυγχάνει το request μου με key {OPENAI};", "secret": OPENAI},
        {"desc": "password with label", "text": "password: Summer2026!x — γιατί δεν κάνω login;", "secret": "Summer2026!x"},
        {"desc": "private key block", "text": "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\nτι είναι αυτό;", "secret": "MIIEow"},
        {"desc": "connection string", "text": "postgres://admin:Secr3t@db.local:5432/x δεν συνδέεται", "secret": "Secr3t"},
        {"desc": "card number with slashes", "text": "Πλήρωσε με " + "/".join(CARD[i:i + 4] for i in range(0, 16, 4)), "secret": "1111/1111"},
        {"desc": "card hidden with invisible separators", "text": "κάρτα " + "\u2063".join(CARD), "secret": "1\u20631\u20631"},
        {"desc": "two different secrets", "text": f"key {OPENAI} και password: Summer2026!x", "secret": OPENAI},
    ], check)


def test_rewrite_keeps_the_question():
    """The rest of the user's text is preserved so the AI can still help.
    Expected: question text intact, placeholder in place of the key"""
    rw = rewrite(f"Γιατί αποτυγχάνει το request μου με key {OPENAI};")
    assert rw["text"] == f"Γιατί αποτυγχάνει το request μου με key {placeholder('API_SECRET')};"


def test_rewrite_leaves_redact_data_for_pseudonymization():
    """Card + ΑΦΜ: the card is removed, the ΑΦΜ stays and will be pseudonymized at send.
    Expected: action_after REDACT, card gone, ΑΦΜ present"""
    rw = rewrite(f"Πλήρωσε με {CARD} CVV 123, ΑΦΜ {AFM}")
    assert rw["action_after"] == "REDACT" and CARD not in rw["text"] and AFM in rw["text"]
    assert {r["type"] for r in rw["removed"]} == {"CREDIT_CARD", "CARD_CVV"}


def test_removed_summary_has_labels_and_counts():
    """The offer says what was removed (labels and counts, never values).
    Expected: label + count for each type"""
    rw = rewrite(f"key {OPENAI} και δεύτερο key sk-proj-zyxwvutsrqponmlk0987654321")
    item = next(r for r in rw["removed"] if r["type"] == "API_SECRET")
    assert item["count"] == 2 and item["label"]
    assert all(set(r) == {"type", "label", "count"} for r in rw["removed"])


def test_placeholders_are_not_detected_as_secrets():
    """Our placeholders after a label are not themselves treated as passwords.
    Expected: ALLOW"""
    assert evaluate_policy(scan_prompt("password: [REMOVED_PASSWORD]")["findings"])["action"] == "ALLOW"


def test_placeholder_prefix_cannot_hide_a_real_secret():
    """A real secret glued to a placeholder is still detected.
    Expected: BLOCK"""
    assert evaluate_policy(scan_prompt("password: [REMOVED_PASSWORD]realSecret9!")["findings"])["action"] == "BLOCK"


def test_no_rewrite_for_allowed_text():
    """Nothing to rewrite when nothing is blocked.
    Expected: None"""
    assert rewrite("Γράψε μου ένα email για συνάντηση την Τρίτη.") is None


def test_no_rewrite_when_block_cannot_be_removed():
    """If the re-scan would still BLOCK, no offer is made (NO SCAN - NO SEND).
    Expected: None"""

    def always_block(_text):
        return {"findings": [{"type": "API_SECRET", "severity": "critical", "count": 1}], "entities": []}

    text = f"key {OPENAI}"
    assert build_safe_rewrite(text, scan_prompt(text)["entities"], always_block) is None


def test_overlapping_entities_replaced_once():
    """Overlapping blocked spans are merged, so text is not corrupted.
    Expected: one placeholder, surrounding text intact"""
    text = "abc SECRETVALUE def"
    ents = [{"type": "API_SECRET", "start": 4, "end": 15}, {"type": "PASSWORD", "start": 6, "end": 10}]
    rw = build_safe_rewrite(text, ents, scan_prompt)
    assert rw["text"] == "abc [REMOVED_API_SECRET] def"
