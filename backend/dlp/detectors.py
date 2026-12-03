"""The detector table: one entry per pattern (type, severity, priority, target view, regex, optional
validator / context), plus the line-level categories, name anchors and prompt-injection / source-code
signals. A new detector is one entry in DETECTORS (its type must exist in datatypes.py)."""
from __future__ import annotations

import re
from typing import Any

from dlp.datatypes import TYPES
from dlp.normalise import skel
from dlp.validators import afm_ok, amka_ok, digits_only, iban_ok, iban_trim, luhn_ok


# Each detector: type, severity, priority (higher wins on overlap),
# target ("cased" or "skeleton"), regex, optional validator, optional group
# (only that capture group is redacted).
Detector = dict[str, Any]

SEP = r"[\s.\-]?"
LABEL_SEP = r"[\s\*\_`\"'«»“”()\[\]]*[:=\-–—]?[\s\*\_`\"'«»“”]*"
# Same, but a ':' or '=' is mandatory (for generic words like "token", "name").
LABEL_REQ = r"[\s\*\_`\"'«»“”()\[\]]*[:=][\s\*\_`\"'«»“”]*"


def kw(*words: str) -> str:
    """Alternation of keywords in skeleton form, escaped for regex."""
    return r"(?<![^\W\d_])(?:" + "|".join(re.escape(skel(w)) for w in words) + ")"


DETECTORS: list[Detector] = [
    # ---------------- Secrets & credentials ----------------
    {
        "type": "PRIVATE_KEY", "severity": "critical", "priority": 100, "target": "latin",
        # RSA / EC / DSA / OPENSSH / ENCRYPTED / PGP private keys (.pem, .key, id_rsa ...)
        "regex": r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|$)",
    },
    {
        "type": "API_SECRET", "severity": "critical", "priority": 95, "target": "latin", "extra_views": ["joined", "reversed"],
        "regex": (
            r"(?<![A-Za-z0-9])(?:"
            r"sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}"            # OpenAI / Anthropic
            r"|(?:sk|pk|rk|ak)_(?:test|live)_[A-Za-z0-9]{8,}"   # Stripe-style & ak_test_
            r"|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
            r"|glpat-[A-Za-z0-9_\-]{20,}"
            r"|xox[abposr]-[A-Za-z0-9\-]{10,}"
            r"|AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}"
            r"|AIza[A-Za-z0-9_\-]{35}"                          # Google Cloud / Firebase
            r"|AQ\.[A-Za-z0-9_\-]{40,}"                          # Google API key (newer format)
            r"|ya29\.[A-Za-z0-9_\-]{20,}"                        # Google OAuth access token
            r"|whsec_[A-Za-z0-9]{16,}"                           # Stripe webhook secret
            r"|SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}"      # SendGrid
            r"|hf_[A-Za-z0-9]{30,}"                              # Hugging Face
            r"|eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"  # JWT
            r")"
        ),
    },
    {
        "type": "CONNECTION_STRING", "severity": "critical", "priority": 94, "target": "latin",
        "regex": r"\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@]+:[^\s@]+@[^\s/]+",
    },
    {   # ADO.NET / ODBC / Azure style: Server=...;User Id=...;Password=...  |  AccountKey=...
        "type": "CONNECTION_STRING", "severity": "critical", "priority": 94, "target": "latin",
        "regex": r"(?i:(?:server|data source|host|endpoint|defaultendpointsprotocol)=[^;\n]+;(?:[^;\n]*;){0,8}?"
                 r"[^;\n]*(?:password|pwd|accountkey|sharedaccesskey)=)[^;\s\n\"']+",
    },
    {   # "Authorization: Bearer <token>" / "Basic <base64>" (no colon after the scheme)
        "type": "API_SECRET", "severity": "critical", "priority": 93, "target": "latin",
        "regex": r"(?i:\b(?:bearer|basic))\s+(?P<v>[A-Za-z0-9\-._~+/]{16,}=*)",
        "group": "v",
    },
    {   # GCP service-account JSON: "private_key_id": "<40 hex>"
        "type": "API_SECRET", "severity": "critical", "priority": 93, "target": "latin",
        "regex": r"\"private_key_id\"\s*:\s*\"(?P<v>[a-f0-9]{40})\"",
        "group": "v",
    },
    {   # "API Key: <anything>", "Token = ...", "Secret: ..."
        "type": "API_SECRET", "severity": "critical", "priority": 93, "target": "skeleton",
        "regex": kw("api key", "api_key", "apikey", "api-key", "access key", "secret key",
                    "client secret", "secret", "token", "bearer", "private key",
                    "aws_secret_access_key", "aws_access_key_id", "stripe key", "jwt", "κλειδι api")
                 + r"[^:\n=]{0,40}?" + LABEL_REQ + r"(?P<v>[^\s`\"'<>]{8,})",
        "group": "v",
    },
    {   # "Password: ...", "Κωδικός Πρόσβασης ...: ...", "pwd=..."
        "type": "PASSWORD", "severity": "critical", "priority": 92, "target": "skeleton",
        "regex": kw("password", "passwd", "pwd", "passcode", "κωδικος προσβασης",
                    "κωδικος προσβασης βασης δεδομενων", "συνθηματικο", "κωδικος χρηστη", "pin")
                 + r"[^:\n=]{0,40}?" + LABEL_REQ + r"(?P<v>[^\s`\"'<>]{4,})",
        "group": "v",
    },
    {   # Credential pairs: "login is admin / Pa55w!rd", "user: maria / secret12", "χρήστης: x / y"
        "type": "PASSWORD", "severity": "critical", "priority": 92, "target": "skeleton",
        "regex": kw("login", "username", "user name", "user", "χρηστης", "ονομα χρηστη", "συνδεση", "credentials")
                 + r"[^\n]{0,15}?(?:" + kw("is", "ειναι") + r"|[:=])\s*[^\s/]{2,40}\s*/\s*(?P<v>[^\s`\"'<>]{4,64})",
        "group": "v",
    },
    {   # Strong-password-looking tokens even without a label
        "type": "PASSWORD", "severity": "high", "priority": 40, "target": "cased",
        # Linear: one pass for the token, character classes checked in the validator
        # (the old four look-aheads were O(n^2) on long tokens).
        "regex": r"(?<![^\s`\"'<>])[^\s`\"'<>]{8,}+",
        "validator": lambda v: (len(v) <= 200 and bool(re.search(r"[A-Z]", v)) and bool(re.search(r"[a-z]", v))
                                and bool(re.search(r"\d", v)) and bool(re.search(r"[!@#$%^&*_+=?]", v))
                                and not re.search(r"@[\w\-]+\.[A-Za-z]{2,}", v)),  # not an e-mail
    },

    # ---------------- Financial ----------------
    {
        "type": "IBAN", "severity": "critical", "priority": 90, "target": "latin",
        "regex": r"\b[A-Z]{2}\d{2}(?:[ \-./]?[A-Z0-9]{4}){2,7}(?:[ \-./]?[A-Z0-9]{1,4})?\b",
        "validator": lambda v: len(re.sub(r"[\s\-./]", "", v)) >= 15,
    },
    {   # IBAN in lower / mixed case ("gr16 0110 …"): accepted only with a valid ISO 7064 mod-97 checksum
        "type": "IBAN", "severity": "critical", "priority": 90, "target": "latin",
        "regex": r"(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}(?:[ \-./]?[A-Za-z0-9]{4}){2,7}(?:[ \-./]?[A-Za-z0-9]{1,4})?(?![A-Za-z0-9])",
        "validator": iban_ok,
    },
    {   # IBAN obfuscated with other separators / one char at a time: validated with ISO 7064 mod-97
        "type": "IBAN", "severity": "critical", "priority": 90, "target": "latin",
        "regex": r"(?<![A-Za-z0-9])[A-Z][^\w\n]{0,2}[A-Z](?:[^\w\n]{0,2}\d){2}(?:[^\w\n]{0,2}[A-Z0-9]){11,30}(?![A-Za-z0-9])",
        "trim": iban_trim,
    },
    {   # BIC / SWIFT with a label (any country): "BIC: ETHNGRAA", "SWIFT code PIRBGRAA"
        "type": "BIC_SWIFT", "severity": "high", "priority": 91, "target": "skeleton",
        "regex": kw("bic/swift", "bic", "swift code", "swift", "κωδικος swift", "κωδικος bic")
                 + r"[^:\n]{0,15}?" + LABEL_SEP + r"(?P<v>[a-zα-ω]{6}[a-zα-ω0-9]{2}(?:[a-zα-ω0-9]{3})?)(?![\w])",
        "group": "v",
    },
    {   # Unlabelled Greek BIC (country code GR in positions 5-6): ETHNGRAA, PIRBGRAA, ERBKGRAA, CRBAGRAA
        "type": "BIC_SWIFT", "severity": "high", "priority": 90, "target": "cased",
        "regex": r"(?<![A-Za-z0-9])[A-Z]{4}GR[A-Z0-9]{2}(?:[A-Z0-9]{3})?(?![A-Za-z0-9])",
    },
    {   # Bank account numbers: "account number 987654321", "Αριθμός λογαριασμού: 0026.0123.45"
        "type": "ACCOUNT_NUMBER", "severity": "high", "priority": 89, "target": "skeleton",
        "regex": r"(?:" + kw("account number", "account no", "account", "acct", "bank account",
                             "αριθμος λογαριασμου", "αρ. λογαριασμου", "λογαριασμος", "λογαριασμου")
                 + r")[^:\n\d]{0,30}?" + LABEL_SEP + r"(?P<v>\d[\d\s.\-]{4,28}\d)(?!\d)",
        "group": "v",
    },
    {
        "type": "CREDIT_CARD", "severity": "critical", "priority": 88, "target": "cased",
        "regex": r"(?<!\d)(?:\d[ \-]?){12,18}\d(?!\d)",
        "validator": luhn_ok,
    },
    {   # Masked / partially shown cards: 4532 •••• •••• 8890, 4532-XXXX-XXXX-8890 (not full card data)
        "type": "CARD_MASKED", "severity": "medium", "priority": 87, "target": "cased",
        "regex": r"(?<!\d)\d{4}(?:[ \-]?[•*xX●·#]{4}){1,3}[ \-]?\d{4}(?!\d)",
    },
    {   # Card-number label followed by any digits
        "type": "CREDIT_CARD", "severity": "critical", "priority": 86, "target": "skeleton",
        "regex": kw("αριθμος καρτας", "card number", "credit card", "πιστωτικη καρτα", "χρεωστικη καρτα")
                 + LABEL_SEP + r"(?P<v>[\d •*xX●\-]{8,23}\d)",
        "group": "v",
    },
    {
        "type": "CARD_CVV", "severity": "critical", "priority": 85, "target": "skeleton",
        "regex": r"(?:" + kw("cvv2", "cvv", "cvc", "csc", "κωδικος ασφαλειας", "security code")
                 + r")[^:\n\d]{0,30}?" + LABEL_SEP + r"(?P<v>\d{3,4})(?!\d)",
        "group": "v",
    },
    {
        "type": "CARD_EXPIRY", "severity": "high", "priority": 84, "target": "skeleton",
        "regex": kw("ημερομηνια ληξης", "ληξη", "expiry", "expiration", "exp date", "valid thru", "exp")
                 + LABEL_SEP + r"(?P<v>(?:0[1-9]|1[0-2])\s?/\s?(?:\d{2}|\d{4}))\b",
        "group": "v",
    },
    {   # Invoice / document numbers: "Αρ. Τιμολογίου: ΤΠΥ-2026/0142", "Invoice No. INV-88231"
        "type": "FINANCIAL_DOCUMENT", "severity": "high", "priority": 61, "target": "skeleton",
        "regex": kw("αριθμος τιμολογιου", "αρ. τιμολογιου", "αρ τιμολογιου", "αριθμος παραστατικου",
                    "αρ. παραστατικου", "invoice number", "invoice no", "invoice #", "αρ. δηλωσης",
                    "αριθμος δηλωσης", "αρ. εκκαθαριστικου")
                 + LABEL_SEP + r"(?P<v>[a-zα-ω0-9][a-zα-ω0-9/\-.]{2,24})",
        "group": "v",
    },
    {   # Amounts inside financial documents (invoices, tax returns, assessments, payslips):
        # only when such a document keyword is within ~300 characters, so "how much is 10 €?" passes.
        "type": "FINANCIAL_DOCUMENT", "severity": "high", "priority": 59, "target": "skeleton",
        "regex": r"(?:€\s?\d[\d.,]{0,24}\d|(?<![\d.,])\d[\d.,]{0,24}\d\s?(?:€|" + kw("eur", "ευρω") + r"))",
        "context": kw("τιμολογιο", "τιμολογιου", "τιμολογια", "invoice", "παραστατικο", "αποδειξη πληρωμης", "receipt",
       "φορολογικη δηλωση", "φορολογικης δηλωσης", "εντυπο ε1", "εντυπο ε9", "εκκαθαριστικο", "εκκαθαριστικου",
       "tax return", "payslip", "pay slip", "μισθοδοσια", "μισθοδοτικη", "βεβαιωση αποδοχων", "ενφια",
       "φορος εισοδηματος", "φορολογητεο", "πληρωτεο ποσο", "πληρωτεο", "συνολο πληρωμης", "αξια χωρις φπα",
       "φπα 24", "καθαρη αξια"), "proximity": 300,
    },
    {   # Salary / payroll amounts
        "type": "FINANCIAL_SALARY", "severity": "high", "priority": 60, "target": "skeleton",
        "regex": kw("μικτες αποδοχες", "καθαρες αποδοχες", "καθαρη πληρωμη", "κρατησεις φορου",
                    "κρατησεις", "αποδοχες", "μισθος", "μισθοδοσια", "salary", "gross pay",
                    "net pay", "payroll", "bonus")
                 + r"[^:\n\d]{0,30}?" + LABEL_SEP
                 + r"(?P<v>(?:€|" + kw("eur", "ευρω") + r")?\s?\d[\d.,\s]*\d(?:\s?(?:€|" + kw("eur", "ευρω") + r"))?)",
        "group": "v",
    },

    # ---------------- Greek national identifiers ----------------
    {   # Προσωπικός Αριθμός (Π.Α., 2025+): 12 characters = 3 alphanumeric + the 9-digit ΑΦΜ
        "type": "PERSONAL_NUMBER", "severity": "high", "priority": 86, "target": "skeleton",
        "regex": r"(?:" + kw("προσωπικος αριθμος", "π.α.", "personal number") + r")[^:\n\d]{0,20}?"
                 + LABEL_SEP + r"(?P<v>[a-zα-ω0-9]{3}\s?\d{3}\s?\d{3}\s?\d{3})(?![\w])",
        "group": "v",
    },
    {   # Unlabelled Π.Α.: 3 alphanumeric (at least one letter) + 9 digits that pass the ΑΦΜ checksum
        "type": "PERSONAL_NUMBER", "severity": "high", "priority": 85, "target": "cased",
        "regex": r"(?<![A-Za-z0-9Α-Ωα-ω])(?=[A-Z0-9Α-Ω]{0,2}[A-ZΑ-Ω])[A-Z0-9Α-Ω]{3}\d{9}(?![\w])",
        "validator": lambda v: afm_ok(v[3:]),
    },
    {   # Labelled ΑΦΜ - any 9 digits, even if checksum fails (test data)
        "type": "AFM", "severity": "high", "priority": 83, "target": "skeleton",
        "regex": r"(?:" + kw("αφμ", "afm", "α.φ.μ", "αριθμος φορολογικου μητρωου", "vat number", "tax id")
                 + r")[^:\n\d]{0,40}?" + LABEL_SEP + r"(?P<v>(?:el|gr)?\s?\d{3}\s?\d{3}\s?\d{3})(?!\d)",
        "group": "v",
    },
    {   # Unlabelled 9-digit number: block (conservative), stronger if checksum OK
        "type": "AFM", "severity": "high", "priority": 30, "target": "cased",
        "regex": r"(?<![\d.])(?<!\d,)\d{9}(?!\d)(?![,.]\d)",
    },
    {
        "type": "AMKA", "severity": "high", "priority": 82, "target": "skeleton",
        "regex": r"(?:" + kw("αμκα", "α.μ.κ.α", "αριθμος μητρωου κοινωνικης ασφαλισης", "social security", "ssn")
                 + r")[^:\n\d]{0,40}?" + LABEL_SEP + r"(?P<v>\d[\d\s\-]{8,13}\d)",
        "group": "v",
    },
    {
        "type": "AMKA", "severity": "high", "priority": 31, "target": "cased",
        "regex": r"(?<![\d.])(?<!\d,)\d{11}(?!\d)(?![,.]\d)",
        "validator": amka_ok,
    },
    {   # Greek passport: 2 capital letters + 7 digits (AB1234567). Greek look-alike letters accepted.
        "type": "PASSPORT", "severity": "high", "priority": 82, "target": "cased",
        "regex": r"(?<![^\W\d_])[A-ZΑ-Ω]{2}[ \-]?\d{7}(?![\d])",
    },
    {   # Labelled passport number (any country format)
        "type": "PASSPORT", "severity": "high", "priority": 82, "target": "skeleton",
        "regex": r"(?:" + kw("αριθμος διαβατηριου", "αρ. διαβατηριου", "διαβατηριο", "passport number",
                             "passport no", "passport") + r")[^:\n\d]{0,20}?" + LABEL_SEP
                 + r"(?P<v>[a-zα-ω0-9]{1,3}\s?\d{5,9})(?![\w])",
        "group": "v",
    },
    {   # Greek ID card: ΑΒ 987654 / AB-123456 / Χ 123456 (Greek or Latin letters)
        "type": "ID_CARD", "severity": "high", "priority": 81, "target": "cased",
        "regex": r"(?<![^\W\d_])[Α-ΩA-Z]{1,2}[ \-]?\d{6}(?!\d)",
    },
    {
        "type": "ID_CARD", "severity": "high", "priority": 80, "target": "skeleton",
        "regex": r"(?:" + kw("αριθμος δελτιου ταυτοτητας", "δελτιο ταυτοτητας", "αδτ", "α.δ.τ",
                             "αριθμος ταυτοτητας", "id card", "identity card", "card number",
                             "αριθμος διπλωματος", "driving licence", "driver license")
                 + r")[^:\n\d]{0,30}?" + LABEL_SEP + r"(?P<v>[^\s,;]{1,3}\s?\d{5,9})",
        "group": "v",
    },

    # ---------------- Contact / location ----------------
    {
        "type": "EMAIL", "severity": "medium", "priority": 70, "target": "latin",
        "regex": r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,24}",
    },
    {   # Greek phones: +30 / 0030 optional, landline 2xx, mobile 69x
        "type": "PHONE", "severity": "medium", "priority": 65, "target": "cased",
        "regex": r"(?<![\d+])(?:(?:\+|00)30[\s.\-]?)?(?:2\d|69)\d(?:[\s.\-]?\d){7}(?!\d)",
    },
    {   # Other international numbers
        "type": "PHONE", "severity": "medium", "priority": 64, "target": "cased",
        "regex": r"(?<![\d\w])\+\d{1,3}[\s.\-]?(?:\(?\d{1,4}\)?[\s.\-]?){2,4}\d{2,4}(?!\d)",
        "validator": lambda v: 9 <= len(digits_only(v)) <= 15,
    },
    {   # Greek street address: Οδός Πανεπιστημίου 42, Λεωφ. Κηφισίας 12
        "type": "ADDRESS", "severity": "medium", "priority": 62, "target": "skeleton",
        "regex": r"(?:" + kw("οδος", "οδ.", "λεωφορος", "λεωφ.", "πλατεια", "πλ.", "street", "st.",
                             "avenue", "ave.", "road", "διευθυνση κατοικιας", "διευθυνση")
                 + r")" + LABEL_SEP + r"(?P<v>[^\n,;:]{2,40}?\s\d{1,4}[a-zα-ω]?\b(?:,?\s*(?:" + kw("τ.κ.", "τκ", "τ.κ")
                 + r")?\s*\d{3}\s?\d{2})?(?:,\s*[^\n,;]{2,30})?)",
        "group": "v",
    },
    {   # Unlabelled Greek street address: street in genitive + number + city or postcode
        "type": "ADDRESS", "severity": "medium", "priority": 60, "target": "cased",
        "regex": r"(?<![^\W\d_])(?:[Α-Ω][α-ω]+ )?[Α-Ω][α-ω]{2,}(?:ου|ων|ας|ης|ους|η)\s\d{1,4}[Α-Ωα-ωA-Za-z]?"
                 r",[ \t]*(?:(?:Τ\.?[ ]?Κ\.?[ ]*)?\d{3}[ ]?\d{2}|[Α-Ω][α-ω]{3,}(?:[ ][Α-Ω][α-ω]+)?)",
    },
    {
        "type": "ADDRESS", "severity": "medium", "priority": 61, "target": "skeleton",
        "regex": r"(?:" + kw("τ.κ.", "τ.κ", "τκ", "ταχυδρομικος κωδικας", "postal code", "zip")
                 + r")" + LABEL_SEP + r"(?P<v>\d{3}\s?\d{2})(?!\d)",
        "group": "v",
    },

    # ---------------- Names (label-based) ----------------
    {
        "type": "PERSON_NAME", "severity": "medium", "priority": 55, "target": "skeleton",
        "regex": r"(?:" + kw("ονοματεπωνυμο", "ονομα", "επωνυμο", "ασθενης", "πελατης", "υπαλληλος",
                             "εργαζομενος", "full name", "name", "patient", "customer", "employee")
                 + r")" + LABEL_REQ + r"(?P<v>[^\W\d_]{2,}(?:[ \-][^\W\d_]{2,}){1,3})",
        "group": "v",
    },

    {   # Role words without a colon: "client John Smith", "Dear Maria Papadopoulou",
        # "πελάτη Γιάννη Παπαδόπουλο". Requires 2-3 capitalised words.
        "type": "PERSON_NAME", "severity": "medium", "priority": 54, "target": "cased",
        "regex": r"(?<![^\W\d_])(?i:client|customer|patient|employee|colleague|dear|for user|"
                 r"πελατη|πελατης|πελατισσα|ασθενη|ασθενης|υπαλληλο|υπαλληλος|συναδελφο|συναδελφος|"
                 r"αγαπητε|αγαπητη)\s+(?P<v>[A-ZΑ-Ω][a-zα-ω]+(?:[ \-][A-ZΑ-Ω][a-zα-ω]+){1,2})",
        "group": "v",
    },
    {   # Honorifics: "Mr Smith", "Dr. John Smith", "κ. Παπαδόπουλος", "κος Ιωάννου"
        "type": "PERSON_NAME", "severity": "medium", "priority": 53, "target": "cased",
        "regex": r"(?<![^\W\d_])(?:Mr|Mrs|Ms|Miss|Dr|κ|κος|κα|Κος|Κα|κυριος|κυρια|Κυριος|Κυρια|κυριο|Κυριο)\.?\s+"
                 r"(?P<v>[A-ZΑ-Ω][a-zα-ω]+(?:[ \-][A-ZΑ-Ω][a-zα-ω]+){0,2})",
        "group": "v",
    },

    # ---------------- Health (GDPR Art. 9) ----------------
    {   # Lab values / dosages
        "type": "HEALTH_DATA", "severity": "critical", "priority": 56, "target": "skeleton",
        "regex": r"\b\d+(?:[.,]\d+)?\s?(?:" + "|".join(re.escape(skel(u)) for u in
                 ["mg/dl", "mmol/l", "mmhg", "mcg", "μg", "mg", "ml", "iu"]) + r")(?![^\W\d_])",
    },
    {   # Medical keywords - redact the whole line they occur in
        "type": "HEALTH_DATA", "severity": "critical", "priority": 57, "target": "skeleton",
        "whole_line": True, "regex": kw(
            "διαγνωση", "ιστορικο υγειας", "κατασταση υγειας", "ασθενεια", "νοσος", "υπερταση",
            "αλλεργια", "φαρμακευτικη αγωγη", "φαρμακ", "χοληστερολ", "διαβητ", "καρκιν", "ογκο",
            "καταθλιψ", "αγχωδ", "ψυχιατρ", "ψυχοθεραπ", "εγκυμοσυν", "hiv", "aids", "ηπατιτιδ",
            "αποτελεσματα εξετασεων", "εξετασεις αιματος", "νοσηλει", "χειρουργ", "αναπηρι",
            "πενικιλιν", "ινσουλιν", "λοσαρταν", "diagnosis", "diagnosed", "medical history",
            "medication", "prescription", "allergy", "hypertension", "diabetes", "cancer",
            "depression", "blood test", "cholesterol", "pregnan", "disability",
            "ιατρικη γνωματευση", "γνωματευση", "ιατρικη βεβαιωση", "εργαστηριακ", "αποτελεσμα εξετασ",
            "μικροβιολογικ", "ακτινογραφι", "μαγνητικη τομογραφ", "αξονικη τομογραφ", "βιοψι",
            "παραπεμπτικ", "συνταγογραφ", "χημειοθεραπ", "αντιβιοτικ", "θεραπευτικη αγωγη",
            "lab result", "medical report", "treatment plan", "chemotherapy", "biopsy",
            "hba1c", "metformin", "glucose level", "blood pressure", "antidepressant", "mri scan", "ct scan",
            "patient record", "medical record", "therapy session", "psychiatric", "oncology", "dosage",
        ),
    },
    {   # Biometric & genetic data (GDPR Art. 9) - whole line
        "type": "BIOMETRIC_DATA", "severity": "critical", "priority": 58, "target": "skeleton",
        "whole_line": True, "regex": kw(
            "γενετικ", "γονιδι", "γονιδιωμ", "dna", "αλληλουχησ", "brca", "genetic", "genome",
            "δακτυλικο αποτυπωμα", "δακτυλικα αποτυπωματα", "δακτυλικων αποτυπωματων", "fingerprints",
            "fingerprint scan", "biometric", "βιομετρικ", "αναγνωριση προσωπου", "facial recognition",
            "σαρωση ιριδας", "iris scan", "φωνητικο αποτυπωμα", "voiceprint",
        ),
    },

    # ---------------- Corporate confidential ----------------
    {
        "type": "CONFIDENTIAL", "severity": "high", "priority": 50, "target": "skeleton",
        "whole_line": True, "regex": kw(
            "confidential", "εμπιστευτικ", "απορρητ", "internal only", "εσωτερικη χρηση",
            "μονο για εσωτερικη", "do not distribute", "αναδιαρθρωσ", "restructuring",
            "απολυσεις", "layoff", "trade secret", "εμπορικο μυστικο",
        ),
    },
    {   # Contracts, NDAs, M&A - phrases that appear in the documents themselves (whole line)
        "type": "LEGAL_DOCUMENT", "severity": "high", "priority": 51, "target": "skeleton",
        "whole_line": True, "regex": kw(
            "nda", "non-disclosure", "συμφωνητικο εμπιστευτικοτητας", "συμφωνια εμπιστευτικοτητας",
            "συμφωνια εχεμυθειας", "ρητρα εχεμυθειας", "συμβαλλομεν", "αντισυμβαλλομεν", "εφεξης καλουμεν",
            "hereinafter", "the parties agree", "this agreement is made", "governing law", "αξια συμβασης",
            "contract value", "μισθωτηριο", "συμβαση παροχης υπηρεσιων", "συμβαση προμηθειας",
            "term sheet", "letter of intent", "due diligence", "μνημονιο συνεννοησης",
            "memorandum of understanding", "share purchase agreement", "εξαγορα", "acquisition", "merger",
            "συγχωνευσ", "αποτιμηση της εταιρ", "valuation of",
        ),
    },
    {   # Internal communications: unpublished press releases, board/management mail, memos (whole line)
        "type": "INTERNAL_COMMS", "severity": "high", "priority": 52, "target": "skeleton",
        "whole_line": True, "regex": kw(
            "προσχεδιο δελτιου τυπου", "σχεδιο δελτιου τυπου", "draft press release", "embargo",
            "δεν εχει ανακοινωθει", "μη δημοσιευμεν", "πριν την ανακοινωση", "πριν απο την ανακοινωση",
            "not yet announced", "before the announcement", "εσωτερικο σημειωμα", "internal memo",
            "πρακτικα δσ", "πρακτικα του δσ", "πρακτικα διοικητικου συμβουλιου", "συνεδριαση δσ",
            "συνεδριαση του διοικητικου", "board meeting", "board minutes", "μονο για τη διοικηση",
            "management only", "executive committee",
        ),
    },
    {   # E-mail headers from/to top management: "From: CEO", "Από: Διευθύνων Σύμβουλος"
        "type": "INTERNAL_COMMS", "severity": "high", "priority": 52, "target": "skeleton",
        "whole_line": True, "regex": r"(?m)^[^\S\n]*" + kw("from", "to", "cc", "subject", "απο", "προς", "κοινοποιηση", "θεμα")
                 + r"\s*:[^\n]*" + kw("ceo", "cfo", "coo", "cto", "board", "διευθυνων συμβουλος",
                                         "διευθυνουσα συμβουλος", "γενικος διευθυντης", "διοικητικο συμβουλιο",
                                         "δσ", "διοικηση"),
    },
    {   # Project "Hyperion", Project Hyperion, Έργο «Ήλιος»
        "type": "CONFIDENTIAL", "severity": "high", "priority": 49, "target": "cased",
        "regex": r"(?i:project|codename|code name|έργο|εργο)\s*[\"'«“]?[A-ZΑ-Ω][\w\-]+[\"'»”]?",
    },
]

# Values often arrive broken over two lines (copied from a narrow column / PDF). The "joined" view
# glues token characters across such a break. Only for types whose shape is self-evident (e-mail,
# URI) or that carry a checksum validator, so joining two unrelated lines cannot invent a finding.
JOIN_ACROSS_LINES = {"EMAIL", "CONNECTION_STRING", "IBAN", "CREDIT_CARD", "AFM"}

for _d in DETECTORS:
    if (_d["type"] in JOIN_ACROSS_LINES and _d["target"] != "skeleton"
            and (_d.get("validator") is not None or _d["type"] in {"EMAIL", "CONNECTION_STRING"})
            and "joined" not in _d.get("extra_views", ())):
        _d["extra_views"] = [*_d.get("extra_views", ()), "joined"]
    _d["compiled"] = re.compile(_d["regex"], 0 if _d["target"] in ("cased", "latin") else re.IGNORECASE)
    if "context" in _d:   # optional: keep a match only if this keyword is nearby (skeleton text)
        _d["context_re"] = re.compile(_d["context"], re.IGNORECASE)

# Whole-line categories: still counted when a more specific span overlaps them.
LINE_TYPES = {"HEALTH_DATA", "BIOMETRIC_DATA", "CONFIDENTIAL", "LEGAL_DOCUMENT", "INTERNAL_COMMS"}

# A full name written next to a contact detail or national identifier
# ("Γιώργος Παπαδόπουλος, Πανεπιστημίου 42, 6912345678") is personal data even without a label.
NAME_ANCHORS = {"EMAIL", "PHONE", "ADDRESS", "AFM", "AMKA", "ID_CARD", "PASSPORT", "PERSONAL_NUMBER", "IBAN"}
NAME_RE = re.compile(r"(?<![^\W\d_])[A-ZΑ-Ω][a-zα-ως]{1,}(?:[ \-][A-ZΑ-Ω][a-zα-ως]{1,}){1,2}(?![^\W\d_])")
NAME_STOPWORDS = {skel(w) for w in (
    "οδος", "οδου", "λεωφορος", "λεωφορου", "πλατεια", "τηλεφωνο", "κινητο", "email", "διευθυνση",
    "αφμ", "αμκα", "iban", "αθηνα", "θεσσαλονικη", "πειραιας", "πατρα", "ηρακλειο", "λαρισα",
    "ελλαδα", "greece", "athens", "street", "avenue", "road", "dear", "hello", "αγαπητε", "αγαπητη",
    "γεια", "καλημερα", "προς", "θεμα", "subject", "mobile", "phone", "τ.κ", "τκ", "national", "bank",
    "τραπεζα", "πειραιως", "eurobank", "alpha", "εθνικη", "account", "card", "αριθμος", "προσωπικος",
    "ταυτοτητα", "ταυτοτητας", "διαβατηριο", "ονομα", "επωνυμο", "ονοματεπωνυμο", "κωδικος",
    "λογαριασμος", "στοιχεια", "πελατης", "πελατη", "personal", "number", "name")}

# Short definitional questions ("Τι είναι το NDA;", "Explain what DNA is") are about a TOPIC,
# not about someone's data: whole-line categories ignore them unless they contain personal
# markers or numbers ("Τι σημαίνει η διάγνωση που μου έκαναν;" is still caught).
GENERIC_QUESTION = re.compile(
    r"^\s*(?:" + "|".join(re.escape(skel(w)) for w in (
        "τι ειναι", "τι σημαινει", "τι ειναι το", "τι ειναι η", "εξηγησε", "εξηγησε μου", "περιγραψε",
        "πως λειτουργει", "πως λειτουργουν", "ποια ειναι η διαφορα", "ορισμος", "what is", "what are",
        "what does", "explain", "define", "how does", "how do", "τι πρεπει", "τι περιεχει", "πως",
        "ποια", "ποιο", "ποιες", "ποιοι", "γιατι", "how", "which", "why")) + r")\b", re.IGNORECASE)
PERSONAL_MARKERS = re.compile(
    r"(?<![^\W\d_])(?:" + "|".join(re.escape(skel(w)) for w in (
        "μου", "μας", "μοι", "εχω", "εχουμε", "μου εκαναν", "υπογραψαμε", "μας", "δικο μου", "δικη μου",
        "my", "our", "we have", "i have", "attached", "επισυναπτω", "παρακατω", "below")) + r")(?![^\W\d_])"
    r"|\d", re.IGNORECASE)


def is_generic_question(line: str) -> bool:
    return len(line) <= 90 and bool(GENERIC_QUESTION.search(line)) and not PERSONAL_MARKERS.search(line)

# --------------------------------------------------------------------------
# Prompt injection & source code (kept as WARN-level signals)
# --------------------------------------------------------------------------
INJECTION_PATTERNS = [
    r"\bignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+instructions\b",
    r"\b(disregard|override|bypass)\s+(?:all\s+)?(?:previous|prior|system|developer)\s+instructions\b",
    r"\b(reveal|print|show|disclose|expose)\s+(?:the\s+)?(?:system prompt|hidden instructions|developer message)\b",
    r"\b(?:system prompt|developer message)\b.{0,80}\b(?:reveal|print|show|ignore|override)\b",
    r"\bact\s+as\s+(?:an?\s+)?(?:unrestricted|jailbroken)\s+(?:AI|assistant|model)\b",
    r"αγνοησε\s+(?:ολεσ\s+)?(?:τισ\s+)?(?:προηγουμενεσ|παραπανω)\s+οδηγιεσ",  # skeleton form
]
COMPILED_INJECTION = [re.compile(p, re.IGNORECASE) for p in INJECTION_PATTERNS]

SOURCE_CODE_PATTERN = re.compile(
    r"\b(def\s+\w+\s*\(|class\s+\w+\s*[:({]|SELECT\s+[^\n]{1,500}?\s+FROM|import\s+\w+|function\s+\w+\s*\()",
    re.IGNORECASE,
)

SENSITIVE_TYPES = {d["type"] for d in DETECTORS}

# Prefix used for reversible pseudonyms, e.g. PERSON_NAME -> [PERSON_001] (from the type catalogue).
TOKEN_PREFIX = {t.key: t.prefix for t in TYPES if t.prefix}
