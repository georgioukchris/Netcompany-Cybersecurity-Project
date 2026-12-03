"""The catalogue of sensitive data types: ONE declaration per type.

Everything else is derived from here: the DLP rules and the policy table (policy.py), the labels shown to
people, the pseudonym prefixes (detectors.py), the business categories of the dashboards (intelligence.py)
and the incident filters. A new type = one DataType line here (+ its detector in detectors.py when it is
found in text, + its test vectors in tests/regression/type_vectors.py; tests check all three agree).

Order matters: it is the order in which types are listed to people (most severe first).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Action = Literal["BLOCK", "WARN", "WARN_REDACT", "REDACT", "ALLOW"]
Category = Literal["PERSONAL", "FINANCIAL", "CREDENTIALS", "BUSINESS", "MEDICAL", "THREAT"]
ACTIONS: tuple[str, ...] = ("BLOCK", "WARN", "WARN_REDACT", "REDACT", "ALLOW")
STRICTNESS = {"ALLOW": 0, "REDACT": 1, "WARN_REDACT": 2, "WARN": 3, "BLOCK": 4}


@dataclass(frozen=True)
class DataType:
    key: str
    label: str                  # shown to people (Greek)
    action: Action              # default DLP action (the policy can override it per version / team)
    category: Category          # business category in the dashboards ("THREAT" = attack / evasion signal)
    row: str                    # row of the policy table (POLICY_ROWS)
    prefix: str | None = None   # pseudonym prefix: [AFM_001]; None = never pseudonymised
    critical: bool = False      # makes a WARN incident CRITICAL
    source: Literal["scanner", "pipeline"] = "scanner"   # found in text, or added by a pipeline stage
    floor: Action | None = None  # no policy version may set a weaker action than this (guardrail)


@dataclass(frozen=True)
class PolicyRow:
    key: str
    title: str
    why: str


# Rows of the DLP table, in display order. A row's action is the action of its types.
POLICY_ROWS: tuple[PolicyRow, ...] = (
    PolicyRow("credentials", "Διαπιστευτήρια & Secrets", "Καμία νόμιμη χρήση σε LLMs· η διαρροή σημαίνει άμεση παραβίαση."),
    PolicyRow("uninspectable", "Αρχεία που δεν ελέγχονται", "NO SCAN — NO SEND: ό,τι δεν μπορεί να ελεγχθεί πλήρως δεν αποστέλλεται."),
    PolicyRow("protected", "Προστατευμένα εταιρικά έγγραφα",
              "Περιεχόμενο από έγγραφα που η εταιρεία έχει σημάνει ως εμπιστευτικά δεν φεύγει προς AI."),
    PolicyRow("unapproved_ai", "Μη εγκεκριμένα AI εργαλεία",
              "Μόνο όταν το απαιτεί η πολιτική· αλλιώς προτείνεται ασφαλής μεταφορά στο εταιρικό AI."),
    PolicyRow("payments", "Οικονομικά & Πληρωμές", "PCI-DSS: τα πλήρη στοιχεία καρτών δεν διακινούνται ακάλυπτα."),
    PolicyRow("pii", "Ευαίσθητα Προσωπικά (PII)", "Στέλνονται ως αναστρέψιμα ψευδώνυμα· οι τιμές επανέρχονται μόνο τοπικά."),
    PolicyRow("health", "Δεδομένα Υγείας (GDPR Art. 9)", "Πλαίσιο HR/ασφαλιστικών: απαιτείται προειδοποίηση και επιβεβαίωση."),
    PolicyRow("banking", "Τραπεζικοί Λογαριασμοί", "Αναγκαία για πληρωμές: προειδοποίηση και αποστολή ως ψευδώνυμα."),
    PolicyRow("corporate", "Εταιρικό Απόρρητο", "Προειδοποίηση για αποφυγή ακούσιας διαρροής εκτός εταιρείας."),
    PolicyRow("basic", "Βασικά Δεδομένα", "Χαμηλός κίνδυνος, απαραίτητα για την καθημερινή επικοινωνία."),
)

T = DataType
TYPES: tuple[DataType, ...] = (
    # Secrets & credentials -> BLOCK
    T("PRIVATE_KEY", "ιδιωτικό κλειδί", "BLOCK", "CREDENTIALS", "credentials", "PRIVATE_KEY", critical=True, floor="BLOCK"),
    T("API_SECRET", "API key / token", "BLOCK", "CREDENTIALS", "credentials", "SECRET", critical=True, floor="BLOCK"),
    T("CONNECTION_STRING", "connection string με κωδικό", "BLOCK", "CREDENTIALS", "credentials", "CONNECTION", critical=True,
      floor="BLOCK"),
    T("PASSWORD", "κωδικός πρόσβασης", "BLOCK", "CREDENTIALS", "credentials", "PASSWORD", critical=True, floor="BLOCK"),
    # Banking / payments
    T("IBAN", "IBAN", "WARN_REDACT", "FINANCIAL", "banking", "IBAN", critical=True),
    T("ACCOUNT_NUMBER", "αριθμός λογαριασμού", "WARN_REDACT", "FINANCIAL", "banking", "ACCOUNT"),
    T("CREDIT_CARD", "αριθμός κάρτας", "BLOCK", "FINANCIAL", "payments", "CARD", critical=True, floor="BLOCK"),   # PCI
    T("CARD_MASKED", "καλυμμένος αριθμός κάρτας", "REDACT", "FINANCIAL", "pii", "CARD"),   # already masked
    T("CARD_CVV", "CVV κάρτας", "BLOCK", "FINANCIAL", "payments", "CVV", critical=True, floor="BLOCK"),
    T("CARD_EXPIRY", "λήξη κάρτας", "BLOCK", "FINANCIAL", "payments", "CARD_EXPIRY"),     # part of full card data
    T("FINANCIAL_SALARY", "μισθοδοτικά στοιχεία", "WARN_REDACT", "FINANCIAL", "banking", "AMOUNT"),
    # Personal identifiers -> REDACT (reversible pseudonyms)
    T("AFM", "ΑΦΜ", "REDACT", "PERSONAL", "pii", "AFM"),
    T("AMKA", "ΑΜΚΑ", "REDACT", "PERSONAL", "pii", "AMKA"),
    T("ID_CARD", "αριθμός ταυτότητας", "REDACT", "PERSONAL", "pii", "ID"),
    T("PASSPORT", "αριθμός διαβατηρίου", "REDACT", "PERSONAL", "pii", "PASSPORT"),
    T("PERSONAL_NUMBER", "Προσωπικός Αριθμός (Π.Α.)", "REDACT", "PERSONAL", "pii", "PA"),
    T("BIC_SWIFT", "BIC/SWIFT", "WARN_REDACT", "FINANCIAL", "banking", "BIC"),
    T("FINANCIAL_DOCUMENT", "οικονομικά έγγραφα (τιμολόγια, δηλώσεις, εκκαθαριστικά)", "WARN_REDACT", "FINANCIAL",
      "banking", "FIN_DOC"),
    T("EMAIL", "email", "REDACT", "PERSONAL", "pii", "EMAIL"),
    T("PHONE", "τηλέφωνο", "REDACT", "PERSONAL", "pii", "PHONE"),
    T("ADDRESS", "διεύθυνση", "ALLOW", "PERSONAL", "basic", "ADDRESS"),
    T("PERSON_NAME", "ονοματεπώνυμο", "ALLOW", "PERSONAL", "basic", "PERSON"),
    # Special categories (GDPR Art. 9) -> WARN
    T("HEALTH_DATA", "δεδομένα υγείας (GDPR άρθρο 9)", "WARN", "MEDICAL", "health", "HEALTH", critical=True),
    T("BIOMETRIC_DATA", "βιομετρικά / γενετικά δεδομένα (GDPR άρθρο 9)", "WARN", "MEDICAL", "health", "BIOMETRIC",
      critical=True),
    # Corporate secrecy -> WARN
    T("CONFIDENTIAL", "εμπιστευτικά εταιρικά δεδομένα", "WARN", "BUSINESS", "corporate", "CONFIDENTIAL"),
    T("PROMPT_INJECTION", "πιθανή prompt injection", "WARN", "THREAT", "corporate"),
    T("SOURCE_CODE", "πηγαίος κώδικας", "WARN", "BUSINESS", "corporate"),
    T("LEGAL_DOCUMENT", "νομικά / στρατηγικά έγγραφα (συμβάσεις, NDA, M&A)", "WARN", "BUSINESS", "corporate", "LEGAL"),
    T("INTERNAL_COMMS", "εσωτερική επικοινωνία διοίκησης / αδημοσίευτα δελτία τύπου", "WARN", "BUSINESS", "corporate",
      "INTERNAL"),
    # Evasion signal: invisible characters inside words / numbers -> the user must confirm.
    T("OBFUSCATED_TEXT", "αόρατοι χαρακτήρες μέσα σε λέξεις/αριθμούς (πιθανή απόκρυψη δεδομένων)", "WARN", "THREAT",
      "corporate"),
    # Added by pipeline stages, not found in text by the scanner:
    T("UNINSPECTABLE_FILE", "αρχείο που δεν μπορεί να ελεγχθεί με ασφάλεια", "BLOCK", "THREAT", "uninspectable",
      source="pipeline", floor="BLOCK"),                         # NO SCAN - NO SEND
    T("PROTECTED_DOCUMENT", "δεδομένα από προστατευμένο εταιρικό έγγραφο", "BLOCK", "BUSINESS", "protected",
      critical=True, source="pipeline", floor="BLOCK"),                         # honeytoken found (never named so to users)
    T("UNAPPROVED_AI_TOOL", "μη εγκεκριμένο AI εργαλείο (χρησιμοποίησε το εταιρικό Secure AI Chat)", "BLOCK", "THREAT",
      "unapproved_ai", source="pipeline"),                       # only when UNAPPROVED_AI_MODE=require
)
del T

BY_KEY: dict[str, DataType] = {t.key: t for t in TYPES}


def _check() -> None:
    """Fail at import, not in production, when the catalogue contradicts itself."""
    rows = {r.key for r in POLICY_ROWS}
    problems = []
    if len(BY_KEY) != len(TYPES):
        problems.append("duplicate type key")
    for t in TYPES:
        if t.floor is not None and STRICTNESS[t.action] < STRICTNESS[t.floor]:
            problems.append(f"{t.key}: default action weaker than its floor")
        if t.action not in ACTIONS:
            problems.append(f"{t.key}: unknown action {t.action}")
        if t.row not in rows:
            problems.append(f"{t.key}: unknown policy row {t.row}")
        if not (t.key.isupper() and " " not in t.key):
            problems.append(f"{t.key}: keys are UPPER_SNAKE_CASE")
    problems += [f"policy row {r.key} has no types" for r in POLICY_ROWS if not any(t.row == r.key for t in TYPES)]
    if problems:
        raise ValueError("datatypes catalogue: " + "; ".join(problems))


_check()
