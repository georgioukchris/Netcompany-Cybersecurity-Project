"""Cyber Resilience Act — Regulation (EU) 2024/2847.

Two different positions, kept apart:
  * NexGuard's vendor, as MANUFACTURER of a product with digital elements (the backend, the browser
    extension): Article 13 / Annex I obligations (from 11 Dec 2027) and Article 14 reporting (from 11 Sep 2026);
  * the CUSTOMER that deploys NexGuard: generally not a manufacturer; it keeps the product updated and
    consumes the manufacturer's advisories (and may have NIS2 supply-chain duties instead).
The profile fact `manufactures_digital_products` decides which one a tenant is.
"""
from __future__ import annotations

from compliance.frameworks._common import RISK, document_workflow, notes, owner, register_workflow, review_date, title
from compliance.model import (LEGAL_DECIDE, SENSITIVE, Deadline, FactSpec, FieldSpec, Framework, RegisterSpec,
                              Transition, Workflow)

SOURCE = "https://eur-lex.europa.eu/eli/reg/2024/2847/oj"

PRODUCTS = RegisterSpec(
    id="cra_products", label="Προϊόντα με ψηφιακά στοιχεία και κύκλος ζωής", framework="cra",
    requirements=("CRA-13", "CRA-ANNEX-I-1"),
    fields=(title("Προϊόν / έκδοση"), FieldSpec("category", "Κατηγορία", "enum", True, (("default", "Προεπιλογή"),
            ("important_1", "Σημαντικό — Τάξη I (Παράρτημα III)"), ("important_2", "Σημαντικό — Τάξη II"),
            ("critical", "Κρίσιμο (Παράρτημα IV)"), ("tbd", "Υπό εκτίμηση"))),
            FieldSpec("support_until", "Περίοδος υποστήριξης έως", "date", True),
            FieldSpec("risk_assessment", "Εκτίμηση κινδύνων κυβερνοασφάλειας", "longtext", True),
            FieldSpec("conformity", "Διαδικασία αξιολόγησης συμμόρφωσης"), FieldSpec("docs", "Τεκμηρίωση ασφαλείας", "url"),
            owner(), review_date(), notes()),
    workflow=document_workflow(LEGAL_DECIDE))

COMPONENTS = RegisterSpec(
    id="cra_components", label="Απογραφή λογισμικού (SBOM) — εκδόσεις", framework="cra",
    requirements=("CRA-ANNEX-I-2",),
    fields=(title("SBOM / έκδοση προϊόντος"), FieldSpec("format", "Μορφή", "enum", True, (("cyclonedx", "CycloneDX"),
            ("spdx", "SPDX"), ("other", "Άλλη"))), FieldSpec("location", "Πού φυλάσσεται", "url"),
            FieldSpec("components", "Πλήθος συστατικών", "int"), notes()),
    workflow=register_workflow(),
    description="Το NexGuard παράγει αυτόματα SBOM των εγκατεστημένων πακέτων (Τεκμήρια → Αυτόματη συλλογή → sbom).")

VULNS = RegisterSpec(
    id="cra_vulnerabilities", label="Ευπάθειες προϊόντος και συντονισμένη γνωστοποίηση", framework="cra", sensitive=True,
    requirements=("CRA-ANNEX-I-2", "CRA-14"),
    fields=(title("Ευπάθεια"), FieldSpec("product", "Προϊόν / έκδοση", required=True),
            FieldSpec("aware_at", "Πότε έγινε γνωστή", "datetime", True),
            FieldSpec("actively_exploited", "Ενεργά εκμεταλλεύσιμη;", "bool"),
            FieldSpec("severity", "Σοβαρότητα", "enum", True, RISK), FieldSpec("reporter", "Πηγή (π.χ. security.txt)"),
            FieldSpec("fix_version", "Έκδοση διόρθωσης"), FieldSpec("advisory", "Ανακοίνωση ασφαλείας", "url"), notes()),
    workflow=Workflow(
        initial="triage",
        states={"triage": "Αξιολόγηση", "early_warning": "Έγκαιρη προειδοποίηση (ενεργά εκμεταλλεύσιμη)",
                "notified": "Κοινοποίηση", "fixed": "Διορθώθηκε / ανακοινώθηκε", "final": "Τελική έκθεση",
                "not_applicable": "Δεν αφορά το προϊόν"},
        transitions={
            "triage": (Transition("early_warning", SENSITIVE, "Έγκαιρη προειδοποίηση"),
                       Transition("fixed", SENSITIVE, "Διόρθωση (μη εκμεταλλεύσιμη)"),
                       Transition("not_applicable", LEGAL_DECIDE, "Δεν αφορά", four_eyes=True)),
            "early_warning": (Transition("notified", SENSITIVE, "Κοινοποίηση"),),
            "notified": (Transition("fixed", SENSITIVE, "Διόρθωση"),),
            "fixed": (Transition("final", SENSITIVE, "Τελική έκθεση"),),
        },
        final=("final", "not_applicable"),
        deadlines=(Deadline("cra_early_warning", ("early_warning", "notified", "fixed", "final", "not_applicable"), 24, "aware_at",
                            "Ενεργά εκμεταλλεύσιμη: έγκαιρη προειδοποίηση εντός 24 ωρών", "CRA Άρθρο 14(2)(α)"),
                   Deadline("cra_notification", ("notified", "fixed", "final", "not_applicable"), 72, "aware_at",
                            "Κοινοποίηση εντός 72 ωρών", "CRA Άρθρο 14(2)(β)")),
    ),
    retention_days=10 * 365)

UPDATES = RegisterSpec(
    id="cra_updates", label="Ενημερώσεις ασφαλείας", framework="cra", requirements=("CRA-ANNEX-I-2", "CRA-13"),
    fields=(title("Έκδοση"), FieldSpec("released_on", "Ημερομηνία", "date", True),
            FieldSpec("security_fixes", "Διορθώσεις ασφαλείας", "longtext"), FieldSpec("notes_url", "Σημειώσεις έκδοσης", "url")),
    workflow=register_workflow())

SDL = RegisterSpec(
    id="cra_secure_development", label="Τεκμήρια ασφαλούς ανάπτυξης", framework="cra", requirements=("CRA-ANNEX-I-1",),
    fields=(title("Τεκμήριο"), FieldSpec("kind", "Είδος", "enum", True, (("sast", "SAST"), ("sca", "SCA / εξαρτήσεις"),
            ("secrets", "Σάρωση μυστικών"), ("container", "Σάρωση container"), ("tests", "Δοκιμές ασφαλείας"),
            ("review", "Αναθεώρηση κώδικα"), ("threat_model", "Μοντέλο απειλών"))),
            FieldSpec("run_url", "Εκτέλεση (π.χ. CI)", "url"), FieldSpec("result", "Αποτέλεσμα", "longtext", True), notes()),
    workflow=register_workflow())

FRAMEWORK = Framework(
    id="cra", name="Πράξη για την Κυβερνοανθεκτικότητα (CRA)", short="CRA", jurisdiction="EU",
    instrument="Κανονισμός (ΕΕ) 2024/2847", official_source=SOURCE,
    facts=(FactSpec("manufactures_digital_products", "Κατασκευάζει / διαθέτει στην αγορά της ΕΕ προϊόντα με ψηφιακά στοιχεία;"),
           FactSpec("open_source_steward", "Είναι διαχειριστής λογισμικού ανοικτού κώδικα (open-source steward);")),
    applicability={"any": [{"fact": "manufactures_digital_products", "eq": True}, {"fact": "open_source_steward", "eq": True}]},
    applicability_note="Άρθρο 2: προϊόντα με ψηφιακά στοιχεία που διατίθενται στην αγορά της ΕΕ. Ο πελάτης που απλώς "
                       "χρησιμοποιεί το NexGuard δεν είναι κατασκευαστής.",
    registers=(PRODUCTS, COMPONENTS, VULNS, UPDATES, SDL),
    roles_note="Κατασκευαστής (προμηθευτής του NexGuard) ≠ πελάτης που το εγκαθιστά. Ενεργοποιήστε το μόνο για τον ρόλο του κατασκευαστή.",
    timeline=(("2024-12-10", "Έναρξη ισχύος"), ("2026-06-11", "Διατάξεις για τους κοινοποιημένους οργανισμούς"),
              ("2026-09-11", "Υποχρεώσεις αναφοράς (Άρθρο 14)"), ("2027-12-11", "Πλήρης εφαρμογή")),
)
