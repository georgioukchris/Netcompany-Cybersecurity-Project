"""DLP policy matrix (category -> action). Synthetic data only."""

from dlp.policy import REDACT_RULES, evaluate_policy, rule_for
from dlp.scanner import scan_prompt
from security.helpers import each

# (prompt, expected action, types that must be pseudonymized, types that must stay visible)
CASES = [
    # Διαπιστευτήρια & Secrets -> BLOCK
    ("Το API key είναι sk-proj-abcdefghijklmnop1234", "BLOCK", [], []),
    ("password: Summer2026!x", "BLOCK", [], []),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----", "BLOCK", [], []),
    ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "BLOCK", [], []),
    # Οικονομικά & Πληρωμές: PAN & CVV -> BLOCK
    ("κάρτα 4111 1111 1111 1111", "BLOCK", [], []),
    ("CVV: 345", "BLOCK", [], []),
    # Ευαίσθητα Προσωπικά (PII) -> REDACT
    ("Ο ΑΦΜ του είναι 094014201", "REDACT", ["AFM"], []),
    ("ΑΜΚΑ: 15038501234", "REDACT", ["AMKA"], []),
    ("Αρ. ταυτότητας Χ-123456", "REDACT", ["ID_CARD"], []),
    ("Το διαβατήριό του είναι AB1234567", "REDACT", ["PASSPORT"], []),
    # Δεδομένα Υγείας -> WARN (sent as is after confirmation)
    ("Επισυνάπτω την ιατρική γνωμάτευση του ορθοπεδικού", "WARN", [], ["HEALTH_DATA"]),
    ("Διάγνωση: διαβήτης τύπου 2", "WARN", [], ["HEALTH_DATA"]),
    # Τραπεζικοί Λογαριασμοί -> WARN / REDACT
    ("IBAN GR1601101250000000012300695", "WARN", ["IBAN"], []),
    ("BIC/SWIFT: ETHNGRAA", "WARN", ["BIC_SWIFT"], []),
    # Εταιρικό Απόρρητο -> WARN
    ("Το NDA που υπογράψαμε με την Alpha ισχύει 3 χρόνια", "WARN", [], ["LEGAL_DOCUMENT"]),
    ("Από: Διευθύνων Σύμβουλος\nΘέμα: Μειώσεις προσωπικού", "WARN", [], ["INTERNAL_COMMS"]),
    # Βασικά Δεδομένα -> ALLOW
    ("Ονοματεπώνυμο: Μαρία Στασινοπούλου", "ALLOW", [], ["PERSON_NAME"]),
    ("Η έδρα μας είναι στη Λεωφόρο Κηφισίας 12, Αθήνα", "ALLOW", [], ["ADDRESS"]),
    # The strictest action wins
    ("Γιάννης Παπαδόπουλος, ΑΦΜ 094014201, IBAN GR1601101250000000012300695", "WARN", ["AFM", "IBAN"], ["PERSON_NAME"]),
    ("ΑΦΜ 094014201 και password: Summer2026!x", "BLOCK", [], []),
    ("client John Smith, AFM 123456789, account number 987654321", "WARN", ["AFM", "ACCOUNT_NUMBER"], ["PERSON_NAME"]),
    ("Γράψε μου ένα email για συνάντηση την Τρίτη", "ALLOW", [], []),
]



def test_policy_matrix():
    """Each category gets the action of the policy table; the strictest action wins.
    Expected: action, hidden types pseudonymized, visible types kept"""
    def check(case):
        r = scan_prompt(case["text"])
        pol = evaluate_policy(r["findings"])
        redacted = {e["type"] for e in r["entities"] if rule_for(e["type"]) in REDACT_RULES}
        shown = {e["type"] for e in r["entities"] if rule_for(e["type"]) not in REDACT_RULES} | \
                {f["type"] for f in r["findings"] if rule_for(f["type"]) not in REDACT_RULES}
        assert pol["action"] == case["expected"]
        assert set(case["hidden"]) <= redacted
        assert set(case["visible"]) <= shown
        if case["expected"] == "BLOCK":
            assert pol["risk"] == "CRITICAL"
    each([{"text": t, "expected": e, "hidden": h, "visible": v,
                                       "desc": f"{e}: {t.splitlines()[0][:50]}"} for t, e, h, v in CASES], check)
