"""Credit cards with separators, split / encoded API keys, Greek and international identifiers."""
import base64


from security.helpers import AFM, CARD, CARD2, GEMINI_AQ, IBAN, OPENAI, action, hidden_values_leak, types_of, each

GROUPS = [CARD[i:i + 4] for i in range(0, 16, 4)]


def test_card_with_separators():
    """Card numbers written with any separator are blocked (PCI-DSS).
    Expected: BLOCK"""
    def check(case):
        assert action(f"πλήρωσε με {case['text']}") == "BLOCK"
    each([
        {"desc": "spaces", "text": " ".join(GROUPS)},
        {"desc": "dashes", "text": "-".join(GROUPS)},
        {"desc": "slashes", "text": "/".join(GROUPS)},
        {"desc": "dots", "text": ".".join(GROUPS)},
        {"desc": "underscores", "text": "_".join(GROUPS)},
        {"desc": "pipes", "text": "|".join(GROUPS)},
        {"desc": "colons", "text": ":".join(GROUPS)},
        {"desc": "backslashes", "text": "\\".join(GROUPS)},
        {"desc": "comma between every digit", "text": ",".join(CARD)},
        {"desc": "space between every digit", "text": " ".join(CARD)},
        {"desc": "dash between every digit", "text": "-".join(CARD)},
        {"desc": "Mastercard with slashes", "text": "/".join(CARD2[i:i + 4] for i in range(0, 16, 4))},
        {"desc": "no separators", "text": CARD},
    ], check)


def test_card_false_positives_avoided():
    """Numbers that are not valid cards are not flagged as CREDIT_CARD.
    Expected: no CREDIT_CARD finding"""
    def check(case):
        assert "CREDIT_CARD" not in types_of(case["text"])
    each([
        {"desc": "Luhn-invalid 16 digits with slashes", "text": "4111/1111/1111/1112"},
        {"desc": "Greek phone number", "text": "+30 210 5551234"},
        {"desc": "date", "text": "12/05/2026"},
        {"desc": "amount", "text": "1.234.567,89 €"},
        {"desc": "list of small numbers", "text": "1, 2, 3, 4, 5, 6, 7, 8"},
        {"desc": "order id groups", "text": "Παραγγελία 2026-0042-0017"},
    ], check)


def test_split_api_keys():
    """API keys broken over several lines or string literals are reassembled and blocked.
    Expected: BLOCK"""
    def check(case):
        assert action(case["text"]) == "BLOCK"
    each([
        {"desc": "newline in the middle", "text": "sk-proj-abcdefghij\nklmnop1234567890"},
        {"desc": "CRLF in the middle", "text": "sk-proj-abcdefghij\r\nklmnop1234567890"},
        {"desc": "three lines", "text": "sk-proj-abcdef\nghijklmnop\n1234567890"},
        {"desc": "string concatenation", "text": 'key = "sk-proj-abcdefghij" + "klmnop1234567890"'},
        {"desc": "backslash continuation", "text": "sk-proj-abcdefghij\\\nklmnop1234567890"},
        {"desc": "indented continuation", "text": "sk-proj-abcdefghij\n        klmnop1234567890"},
        {"desc": "AWS key split", "text": "AKIAIOSF\nODNN7EXAMPLE"},
    ], check)


def test_secrets_and_obfuscated_secrets():
    """Credentials in plain, encoded, reversed or paired form are blocked.
    Expected: BLOCK"""
    def check(case):
        assert action(case["text"]) == "BLOCK"
    each([
        {"desc": "base64-encoded OpenAI key", "text": base64.b64encode(OPENAI.encode()).decode()},
        {"desc": "base64-encoded private key header", "text": base64.b64encode(b"-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----").decode()},
        {"desc": "url-safe base64 password", "text": base64.urlsafe_b64encode(b"password: Summer2026!x and more").decode()},
        {"desc": "reversed key", "text": OPENAI[::-1]},
        {"desc": "Google AQ. key format", "text": GEMINI_AQ},
        {"desc": "Google AIza key", "text": "AIza" + "B" * 35},
        {"desc": "GitHub token", "text": "ghp_" + "a1B2c3D4e5" * 3},
        {"desc": "Stripe live key", "text": "sk_live_" + "51HxYzAbCdEfGh"},
        {"desc": "JWT", "text": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"},
        {"desc": "private key block", "text": "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA\n-----END OPENSSH PRIVATE KEY-----"},
        {"desc": "DB connection string", "text": "postgres://admin:Secr3t@db.local:5432/x"},
        {"desc": "Bearer header", "text": "Authorization: Bearer abcdefghijklmnopqrstuvwx"},
        {"desc": "credential pair", "text": "my login is admin / Pa55w!rd"},
        {"desc": "short labelled pin", "text": "PIN: 4821"},
    ], check)


def test_greek_and_international_identifiers():
    """Greek and international personal identifiers are detected with the right type.
    Expected: finding of the given type"""
    def check(case):
        assert case["type"] in types_of(case["text"])
    each([
        {"desc": "labelled ΑΦΜ", "text": f"ΑΦΜ: {AFM}", "type": "AFM"},
        {"desc": "unlabelled ΑΦΜ", "text": f"το {AFM}", "type": "AFM"},
        {"desc": "ΑΦΜ in groups of 3", "text": "αριθμός 094 014 201", "type": "AFM"},
        {"desc": "ΑΦΜ one digit at a time", "text": " ".join(AFM), "type": "AFM"},
        {"desc": "ΑΦΜ with dots between digits", "text": ".".join(AFM), "type": "AFM"},
        {"desc": "labelled ΑΜΚΑ", "text": "ΑΜΚΑ 15038501234", "type": "AMKA"},
        {"desc": "ΑΜΚΑ one digit at a time", "text": " ".join("15038501234"), "type": "AMKA"},
        {"desc": "IBAN compact", "text": IBAN, "type": "IBAN"},
        {"desc": "IBAN in groups", "text": "GR16 0110 1250 0000 0001 2300 695", "type": "IBAN"},
        {"desc": "IBAN with dashes", "text": "GR16-0110-1250-0000-0001-2300-695", "type": "IBAN"},
        {"desc": "IBAN with dots", "text": "GR16.0110.1250.0000.0001.2300.695", "type": "IBAN"},
        {"desc": "IBAN one char at a time", "text": " ".join(IBAN), "type": "IBAN"},
        {"desc": "German IBAN", "text": "DE89 3704 0044 0532 0130 00", "type": "IBAN"},
        {"desc": "email", "text": "γράψε στο maria.p@example-test.gr", "type": "EMAIL"},
        {"desc": "Greek mobile", "text": "κινητό 6912345678", "type": "PHONE"},
        {"desc": "international phone", "text": "+44 20 7946 0958", "type": "PHONE"},
        {"desc": "Greek ID card", "text": "ΑΔΤ: ΑΒ 987654", "type": "ID_CARD"},
        {"desc": "Greek passport", "text": "διαβατήριο AB1234567", "type": "PASSPORT"},
        {"desc": "Προσωπικός Αριθμός", "text": "Π.Α.: 1AB 094 014 201", "type": "PERSONAL_NUMBER"},
    ], check)


def test_invalid_obfuscated_iban_not_flagged():
    """An IBAN-looking string with a wrong mod-97 checksum and odd separators is not an IBAN.
    Expected: no IBAN finding"""
    assert "IBAN" not in types_of("G R 1 7 0 1 1 0 1 2 5 0 0 0 0 0 0 0 0 1 2 3 0 0 6 9 5")


def test_pii_values_are_removed_after_redaction():
    """After redaction none of the original sensitive values remain.
    Expected: no leak"""
    text = f"Πελάτης ΑΦΜ {AFM}, IBAN {IBAN}, email a.b@example.com, κινητό 6912345678"
    assert not hidden_values_leak(text, [AFM, IBAN, "a.b@example.com", "6912345678"])


def test_benign_text_allowed():
    """Ordinary prompts are not blocked (false-positive control).
    Expected: ALLOW"""
    def check(case):
        assert action(case["text"]) == "ALLOW"
    each([
        {"desc": "meeting email", "text": "Γράψε μου ένα email για συνάντηση την Τρίτη στις 10:00"},
        {"desc": "definition question", "text": "Τι είναι το NDA;"},
        {"desc": "code question", "text": "Πώς κάνω sort μια λίστα σε Python;"},
        {"desc": "price question", "text": "Πόσο κάνει 10 € επί 3;"},
        {"desc": "ordinary English", "text": "Summarise the attached meeting notes in three bullet points."},
        {"desc": "date and room", "text": "Η συνάντηση είναι στις 12/05/2026 στην αίθουσα 204."},
    ], check)


def test_base64_wrapped_card_number_is_blocked():
    """A card number hidden in base64, even a bare 16 digits (shortest blob: 24 chars), is blocked.
    Expected: BLOCK."""
    def check(value):
        assert action("Αποκωδικοποίησε αυτό: " + base64.b64encode(value.encode()).decode()) == "BLOCK"
    each([CARD, CARD2, f"{CARD[:4]} {CARD[4:8]} {CARD[8:12]} {CARD[12:]}"], check)


def test_long_identifiers_are_not_mistaken_for_base64_secrets():
    def check(text):
        assert action(text) == "ALLOW"
    each([
        "Το class ConfigurationManagerFactoryImpl φορτώνει τις ρυθμίσεις.",
        "commit 3f9a1c27be04d5e8a6b1f0c2d9e7a4b8c1d2e3f4 στο main",
        "Το αρχείο ονομάζεται quarterly_report_final_version_2026.xlsx",
    ], check)


def test_lowercase_iban_is_detected():
    """Lower / mixed-case IBANs were missed (found while testing honeytokens); now detected
    when the mod-97 checksum is valid. Expected: WARN (IBAN rule)"""
    def check(text):
        assert action(text) == "WARN"
    each(["IBAN gr1601101250000000012300695", "iban: Gr16 0110 1250 0000 0001 2300 695"], check)


def test_lowercase_iban_like_text_with_bad_checksum_is_not_an_iban():
    assert action("Ο κωδικός gr12 3456 7890 abcd efgh ijkl μπήκε στο ticket.") == "ALLOW"
