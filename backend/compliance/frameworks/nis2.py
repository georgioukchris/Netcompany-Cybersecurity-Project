"""NIS2 — Directive (EU) 2022/2555, transposed in Greece by Law 5160/2024 (ΦΕΚ Α' 195/27.11.2024).

Applicability is a classification (sector of Annex I / II, size, special cases), decided by people from
the profile; the engine only shows the reasoning. Incident reporting stages default to the Directive's
Article 23(4) (early warning 24 h, notification 72 h, final report one month after the notification) and
can be changed per tenant where national rules or sector-specific acts differ.
"""
from __future__ import annotations

from compliance.frameworks._common import (CLASSIFICATION, RISK, document_workflow, notes, owner,
                                           register_workflow, review_date, title, verified_workflow)
from compliance.model import (LEGAL_DECIDE, SENSITIVE, Deadline, FactSpec, FieldSpec, Framework,
                              RegisterSpec, Transition, Workflow)

SOURCE = "https://eur-lex.europa.eu/eli/dir/2022/2555/oj"

RISKS = RegisterSpec(
    id="nis2_risks", label="Μητρώο κινδύνων κυβερνοασφάλειας", framework="nis2", requirements=("NIS2-21",),
    fields=(title("Κίνδυνος"), FieldSpec("asset", "Περιουσιακό στοιχείο / υπηρεσία"),
            FieldSpec("likelihood", "Πιθανότητα", "enum", True, RISK), FieldSpec("impact", "Επίπτωση", "enum", True, RISK),
            FieldSpec("treatment", "Αντιμετώπιση", "enum", True, (("mitigate", "Μετριασμός"), ("accept", "Αποδοχή"),
                      ("transfer", "Μεταφορά"), ("avoid", "Αποφυγή"))),
            FieldSpec("measures", "Μέτρα", "longtext"), owner(), review_date(), notes()),
    workflow=register_workflow())

ASSETS = RegisterSpec(
    id="nis2_assets", label="Απογραφή περιουσιακών στοιχείων", framework="nis2", requirements=("NIS2-21",),
    fields=(title("Περιουσιακό στοιχείο"), FieldSpec("kind", "Είδος", "enum", True, (("system", "Σύστημα"),
            ("application", "Εφαρμογή"), ("data", "Δεδομένα"), ("service", "Υπηρεσία"), ("device", "Συσκευή"))),
            FieldSpec("criticality", "Κρισιμότητα", "enum", True, RISK),
            FieldSpec("classification", "Ταξινόμηση πληροφοριών", "enum", False, CLASSIFICATION), owner(), notes()),
    workflow=register_workflow())

POLICIES = RegisterSpec(
    id="nis2_policies", label="Πολιτικές ασφάλειας (έγκριση διοίκησης)", framework="nis2",
    requirements=("NIS2-20", "NIS2-21"),
    fields=(title("Πολιτική"), FieldSpec("area", "Πεδίο του άρθρου 21(2)", "enum", True, (
                ("a", "(α) ανάλυση κινδύνου / ασφάλεια ΣΠ"), ("b", "(β) χειρισμός περιστατικών"),
                ("c", "(γ) επιχειρησιακή συνέχεια / ανάκαμψη"), ("d", "(δ) ασφάλεια εφοδιαστικής αλυσίδας"),
                ("e", "(ε) ασφάλεια απόκτησης / ανάπτυξης / ευπάθειες"), ("f", "(στ) αξιολόγηση αποτελεσματικότητας"),
                ("g", "(ζ) κυβερνοϋγιεινή / εκπαίδευση"), ("h", "(η) κρυπτογραφία"),
                ("i", "(θ) ασφάλεια προσωπικού / έλεγχος πρόσβασης / στοιχεία"), ("j", "(ι) MFA / ασφαλείς επικοινωνίες"))),
            FieldSpec("version", "Έκδοση", required=True, max_length=20), FieldSpec("url", "Έγγραφο", "url"),
            review_date(), notes()),
    workflow=document_workflow(LEGAL_DECIDE))

INCIDENTS = RegisterSpec(
    id="nis2_incidents", label="Σημαντικά περιστατικά και αναφορές (Άρθρο 23)", framework="nis2", sensitive=True,
    requirements=("NIS2-23",),
    fields=(title("Περιστατικό"), FieldSpec("aware_at", "Πότε έγινε γνωστό", "datetime", True),
            FieldSpec("nexguard_incident", "Περιστατικό NexGuard (id)", "int"),
            FieldSpec("significant", "Σημαντικό κατά το άρθρο 23(3);", "enum", True, (("yes", "Ναι"), ("no", "Όχι"), ("tbd", "Υπό εκτίμηση"))),
            FieldSpec("cross_border", "Διασυνοριακός αντίκτυπος;", "bool"),
            FieldSpec("early_warning_at", "Έγκαιρη προειδοποίηση στάλθηκε", "datetime"),
            FieldSpec("notification_at", "Κοινοποίηση στάλθηκε", "datetime"),
            FieldSpec("final_report_at", "Τελική έκθεση στάλθηκε", "datetime"),
            FieldSpec("description", "Περιγραφή, σοβαρότητα, αντίκτυπος", "longtext", True), notes()),
    workflow=Workflow(
        initial="assessing",
        states={"assessing": "Αξιολόγηση", "early_warning": "Έγκαιρη προειδοποίηση εστάλη",
                "notified": "Κοινοποίηση εστάλη", "final": "Τελική έκθεση εστάλη",
                "not_significant": "Μη σημαντικό (τεκμηριωμένα)"},
        transitions={
            "assessing": (Transition("early_warning", SENSITIVE, "Έγκαιρη προειδοποίηση"),
                          Transition("not_significant", LEGAL_DECIDE, "Μη σημαντικό", four_eyes=True)),
            "early_warning": (Transition("notified", SENSITIVE, "Κοινοποίηση περιστατικού"),),
            "notified": (Transition("final", SENSITIVE, "Τελική έκθεση"),),
        },
        final=("final", "not_significant"),
        deadlines=(Deadline("nis2_early_warning", ("early_warning", "notified", "final", "not_significant"), 24, "aware_at", "Έγκαιρη προειδοποίηση εντός 24 ωρών", "NIS2 Άρθρο 23(4)(α)"),
                   Deadline("nis2_notification", ("notified", "final", "not_significant"), 72, "aware_at", "Κοινοποίηση εντός 72 ωρών", "NIS2 Άρθρο 23(4)(β)"),
                   Deadline("nis2_final", ("final", "not_significant"), 72 + 30 * 24, "aware_at",
                            "Τελική έκθεση εντός μηνός από την κοινοποίηση (εδώ: 72 ώρες + 30 ημέρες από τη γνώση)",
                            "NIS2 Άρθρο 23(4)(δ)")),
    ),
    retention_days=5 * 365)

SUPPLIERS = RegisterSpec(
    id="nis2_suppliers", label="Προμηθευτές και κίνδυνος εφοδιαστικής αλυσίδας", framework="nis2",
    requirements=("NIS2-21",),
    fields=(title("Προμηθευτής"), FieldSpec("service", "Υπηρεσία", required=True),
            FieldSpec("criticality", "Κρισιμότητα", "enum", True, RISK),
            FieldSpec("security_clauses", "Ρήτρες ασφάλειας στη σύμβαση;", "bool"),
            FieldSpec("assessment", "Αξιολόγηση ασφάλειας", "longtext"), review_date(), notes()),
    workflow=register_workflow())

VULNS = RegisterSpec(
    id="nis2_vulnerabilities", label="Διαχείριση ευπαθειών", framework="nis2", requirements=("NIS2-21",),
    fields=(title("Ευπάθεια (π.χ. CVE)"), FieldSpec("asset", "Επηρεαζόμενο στοιχείο"),
            FieldSpec("severity", "Σοβαρότητα", "enum", True, RISK), FieldSpec("due", "Προθεσμία διόρθωσης", "date"),
            FieldSpec("fix", "Διόρθωση / μέτρο", "longtext"), owner(), notes()),
    workflow=verified_workflow())

ACCESS = RegisterSpec(
    id="nis2_access_reviews", label="Επανεξετάσεις δικαιωμάτων πρόσβασης", framework="nis2", requirements=("NIS2-21",),
    fields=(title("Σύστημα / ομάδα"), FieldSpec("reviewed_on", "Ημερομηνία", "date", True),
            FieldSpec("findings", "Ευρήματα", "longtext", True), FieldSpec("removed", "Δικαιώματα που αφαιρέθηκαν", "int"), owner()),
    workflow=verified_workflow())

BCDR = RegisterSpec(
    id="nis2_bcdr", label="Επιχειρησιακή συνέχεια και ανάκαμψη (σχέδια και δοκιμές)", framework="nis2",
    requirements=("NIS2-21",),
    fields=(title("Σχέδιο / δοκιμή"), FieldSpec("kind", "Είδος", "enum", True, (("bcp", "Σχέδιο συνέχειας"),
            ("drp", "Σχέδιο ανάκαμψης"), ("backup_test", "Δοκιμή επαναφοράς αντιγράφων"), ("exercise", "Άσκηση"))),
            FieldSpec("rto", "RTO"), FieldSpec("rpo", "RPO"), FieldSpec("performed_on", "Ημερομηνία", "date"),
            FieldSpec("result", "Αποτέλεσμα", "longtext"), owner(), review_date()),
    workflow=verified_workflow())

TRAINING = RegisterSpec(
    id="nis2_training", label="Εκπαίδευση ασφάλειας (συμπεριλαμβανομένης της διοίκησης)", framework="nis2",
    requirements=("NIS2-20", "NIS2-21"),
    fields=(title("Εκπαίδευση"), FieldSpec("audience", "Ομάδα (όχι ονόματα)", required=True),
            FieldSpec("held_on", "Ημερομηνία", "date", True), FieldSpec("participants", "Πλήθος συμμετεχόντων", "int"),
            FieldSpec("management", "Συμμετείχαν μέλη της διοίκησης;", "bool"), notes()),
    workflow=register_workflow())

APPROVALS = RegisterSpec(
    id="nis2_management_approvals", label="Εγκρίσεις διοίκησης για τα μέτρα (Άρθρο 20)", framework="nis2",
    requirements=("NIS2-20",),
    fields=(title("Απόφαση"), FieldSpec("body", "Όργανο (π.χ. ΔΣ)", required=True), FieldSpec("decided_on", "Ημερομηνία", "date", True),
            FieldSpec("scope", "Τι εγκρίθηκε", "longtext", True), FieldSpec("reference", "Αριθμός πρακτικού"), notes()),
    workflow=document_workflow(LEGAL_DECIDE))

FRAMEWORK = Framework(
    id="nis2", name="Κυβερνοασφάλεια NIS2 (ν. 5160/2024)", short="NIS2", jurisdiction="EU",
    instrument="Οδηγία (ΕΕ) 2022/2555 — ν. 5160/2024 (ΦΕΚ Α' 195/27.11.2024)", official_source=SOURCE,
    facts=(FactSpec("nis2_sector", "Τομέας κατά NIS2", "enum", (("annex1", "Παράρτημα I (υψηλής κρισιμότητας)"),
                    ("annex2", "Παράρτημα II (λοιποί κρίσιμοι)"), ("none", "Κανένας"))),
           FactSpec("size_class", "Μέγεθος επιχείρησης", "enum", (("micro", "Πολύ μικρή"), ("small", "Μικρή"),
                    ("medium", "Μεσαία"), ("large", "Μεγάλη"))),
           FactSpec("nis2_designated", "Έχει οριστεί από την αρχή ως οντότητα (ανεξαρτήτως μεγέθους);"),
           FactSpec("nis2_public_admin", "Φορέας δημόσιας διοίκησης εντός πεδίου;")),
    applicability={"any": [{"all": [{"fact": "nis2_sector", "in": ["annex1", "annex2"]},
                                     {"fact": "size_class", "in": ["medium", "large"]}]},
                           {"fact": "nis2_designated", "eq": True}, {"fact": "nis2_public_admin", "eq": True}]},
    applicability_note="Άρθρο 2: μεσαίες και μεγάλες οντότητες των Παραρτημάτων I/II, καθώς και ειδικές περιπτώσεις "
                       "ανεξαρτήτως μεγέθους. Η κατάταξη σε βασική / σημαντική οντότητα (Άρθρο 3) τεκμηριώνεται χωριστά.",
    registers=(RISKS, ASSETS, POLICIES, INCIDENTS, SUPPLIERS, VULNS, ACCESS, BCDR, TRAINING, APPROVALS),
    timeline=(("2023-01-16", "Έναρξη ισχύος της Οδηγίας"), ("2024-10-18", "Εφαρμογή των εθνικών μέτρων (Άρθρο 41)"),
              ("2024-11-27", "ν. 5160/2024 (ΦΕΚ Α' 195)")),
)
