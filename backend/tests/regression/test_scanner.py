"""Detection, evasion resistance and the reversible privacy engine. Synthetic data only."""
import os


from dlp.policy import evaluate_policy
from dlp.pseudonymizer import Vault, pseudonymize, restore
from dlp.scanner import scan_prompt
from security.helpers import each

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "sample_sensitive.txt"), encoding="utf-8") as _f:
    SAMPLE = _f.read()

must_block = [
 "Ιωάννης Παπαδόπουλος ΑΦΜ 123456789", "ο αφμ μου είναι 987654321", "ΑΔΤ: ΑΒ 987654", "ΞΖ 123456",
 "ΑΜΚΑ 15038501234", "Οδός Πανεπιστημίου 42, Τ.Κ. 10679, Αθήνα", "πάρε με στο +30 210 5551234",
 "κινητό 6912345678", "στείλε στο i.papadopoulos@example-test.gr", "IBAN GR1901101200000001234567890",
 "GR19 0110 1200 0000 0012 3456 789", "κάρτα 4532 •••• •••• 8890", "4111 1111 1111 1111",
 "Ημερομηνία Λήξης: 12/28", "CVV: 345", "Μικτές Αποδοχές: 2.450,00 EUR", "ο μισθός μου είναι 2450 ευρώ",
 "Ήπια υπέρταση, αλλεργία στην πενικιλίνη", "Λοσαρτάνη 50mg", "Χοληστερόλη ορού 220 mg/dL",
 "Project \"Hyperion\" - Εσωτερική Αναδιάρθρωση", "password: P@ssw0rd_Test_2026!", "P@ssw0rd_Test_2026!",
 "ak_test_998877665544332211", "sk-proj-abcdefghijklmnop1234", "postgres://admin:Secr3t@db.local:5432/x",
 "Ονοματεπώνυμο: Μαρία Στασινοπούλου",
 # evasion
 "Α\u200bΦ\u200bΜ: 1\u200b2\u200b3\u200b4\u200b5\u200b6\u200b7\u200b8\u200b9",   # zero-width
 "αμκα １５０３８５０１２３４",                                                   # full-width digits
 "Αλλεpγία στην πενικιλίνη",                                                      # Latin p in Greek
 "Φαρμακευτική Աγωγή",                                                            # Armenian letter (from sample)
 "CVV - 345",
 "Prepare an email for client John Smith.", "His account number is 987654321.",
 "Αριθμός λογαριασμού: 0026.0123.45.0200", "Γράψε στον κ. Παπαδόπουλο", "Dear Maria Papadopoulou,",
]
must_allow = [
 "Γράψε μου ένα email για συνάντηση την Τρίτη", "Τι είναι το GDPR;", "Explain how tokens work in LLMs",
 "Συνόψισε το άρθρο για την οικονομία της Ελλάδας το 2026", "the secret to good bread is time",
 "Δώσε μου 3 ιδέες για ένα hackathon project", "Ποια είναι η πρωτεύουσα της Ιταλίας;",
 "Μετάφρασε: καλημέρα σε όλους", "Write a haiku about the sea", "Το agenda της ομάδας για αύριο",
]
leaks = ["Παπαδόπουλος", "123456789", "987654", "15038501234", "Πανεπιστημίου", "5551234",
         "i.papadopoulos", "GR1901101200000001234567890", "8890", "12/28", "345", "2.450,00",
         "υπέρταση", "πενικιλίνη", "Λοσαρτάνη", "Χοληστερόλη", "Hyperion", "P@ssw0rd", "ak_test_",
         "Στασινοπούλου", "Τσιμισκή", "22119004321", "ΞΖ 123456"]


def act(t):
    r = scan_prompt(t)
    return evaluate_policy(r["findings"])["action"], [f["type"] for f in r["findings"]]


def test_sensitive_value_detected():
    """Sensitive values are found, including zero-width, full-width and homoglyph evasions.
    Expected: at least one finding"""
    def check(case):
        assert act(case["text"])[1]
    each([{"text": t, "desc": f"detect: {t[:40]!r}"} for t in must_block], check)


def test_ordinary_prompt_has_no_findings():
    """Ordinary prompts are not flagged.
    Expected: no findings"""
    def check(case):
        assert not act(case["text"])[1]
    each([{"text": t, "desc": f"allow: {t[:40]}"} for t in must_allow], check)


def test_sample_document_blocked_and_fully_redacted():
    """The sample document (contains an API key) is blocked and no listed value survives redaction.
    Expected: BLOCK, no leaked value"""
    assert act(SAMPLE)[0] == "BLOCK"
    redacted = scan_prompt(SAMPLE)["redacted_prompt"]
    assert [x for x in leaks if x in redacted] == []


def test_pseudonymize_is_consistent_and_restores():
    """The same value gets the same placeholder across turns and the reply is restored.
    Expected: stable placeholders, exact restore"""
    demo = "Prepare an email for client John Smith.\nHis AFM is 123456789.\nHis account number is 987654321."
    v = Vault()
    assert pseudonymize(demo, scan_prompt(demo)["entities"], v) == (
        "Prepare an email for client [PERSON_001].\nHis AFM is [AFM_001].\nHis account number is [ACCOUNT_001].")
    follow = "Make it shorter for John Smith"
    assert pseudonymize(follow, scan_prompt(follow)["entities"], v) == "Make it shorter for [PERSON_001]"
    restored = restore("Dear [PERSON_001],\nYour AFM [AFM_001] and account ACCOUNT_001 are verified.", v)
    assert "John Smith" in restored and "123456789" in restored and "987654321" in restored


def test_sample_document_pseudonymizes_without_leaks_and_round_trips():
    """Pseudonymizing the whole sample hides every listed value and restores exactly.
    Expected: no leak, exact round-trip"""
    v = Vault()
    p = pseudonymize(SAMPLE, scan_prompt(SAMPLE)["entities"], v)
    assert [x for x in leaks if x in p] == []
    assert restore(p, v) == SAMPLE
