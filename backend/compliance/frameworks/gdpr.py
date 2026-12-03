"""GDPR — Regulation (EU) 2016/679. Registers and workflows; the requirements are in catalog/gdpr.json.

Deadline defaults are taken from the text (Art. 12(3): one month, extendable by two further months;
Art. 33(1): 72 hours) and are configurable per tenant; they are working aids, not legal advice.
The legal basis is never assumed: every processing activity records it, with a justification, and it
counts only after a person with LEGAL_DECIDE approves it (four-eyes).
"""
from __future__ import annotations

from compliance.frameworks._common import (CLASSIFICATION, YES_NO_TBD, document_workflow, notes, owner,
                                           register_workflow, review_date, title)
from compliance.model import (LEGAL_DECIDE, SENSITIVE, Deadline, FactSpec, FieldSpec, Framework,
                              RegisterSpec, Transition, Workflow)

SOURCE = "https://eur-lex.europa.eu/eli/reg/2016/679/oj"

LEGAL_BASES = (("6.1.a", "Άρθρο 6(1)(α) — συγκατάθεση"), ("6.1.b", "Άρθρο 6(1)(β) — σύμβαση"),
               ("6.1.c", "Άρθρο 6(1)(γ) — έννομη υποχρέωση"), ("6.1.d", "Άρθρο 6(1)(δ) — ζωτικό συμφέρον"),
               ("6.1.e", "Άρθρο 6(1)(ε) — δημόσιο συμφέρον / δημόσια εξουσία"),
               ("6.1.f", "Άρθρο 6(1)(στ) — έννομο συμφέρον"))
ART9 = (("none", "Δεν αφορά ειδικές κατηγορίες"), ("9.2.a", "9(2)(α) ρητή συγκατάθεση"),
        ("9.2.b", "9(2)(β) εργατικό δίκαιο / κοινωνική ασφάλιση"), ("9.2.c", "9(2)(γ) ζωτικό συμφέρον"),
        ("9.2.f", "9(2)(στ) νομικές αξιώσεις"), ("9.2.g", "9(2)(ζ) ουσιαστικό δημόσιο συμφέρον"),
        ("9.2.h", "9(2)(η) υγειονομική περίθαλψη / ιατρική της εργασίας"), ("other", "Άλλη (αιτιολόγηση)"))
TRANSFER = (("none", "Καμία διαβίβαση εκτός ΕΟΧ"), ("adequacy", "Απόφαση επάρκειας (Άρθρο 45)"),
            ("scc", "Τυποποιημένες ρήτρες (Άρθρο 46(2)(γ))"), ("bcr", "Δεσμευτικοί εταιρικοί κανόνες (Άρθρο 47)"),
            ("derogation", "Παρέκκλιση (Άρθρο 49)"), ("tbd", "Προς εκτίμηση"))
RIGHTS = (("access", "Πρόσβαση (Άρθρο 15)"), ("rectification", "Διόρθωση (Άρθρο 16)"),
          ("erasure", "Διαγραφή (Άρθρο 17)"), ("restriction", "Περιορισμός (Άρθρο 18)"),
          ("portability", "Φορητότητα (Άρθρο 20)"), ("objection", "Εναντίωση (Άρθρο 21)"))

ROPA = RegisterSpec(
    id="gdpr_processing", label="Αρχείο δραστηριοτήτων επεξεργασίας (Άρθρο 30)", framework="gdpr",
    requirements=("GDPR-30", "GDPR-6", "GDPR-5.1.B", "GDPR-5.1.C", "GDPR-5.1.E"),
    fields=(title("Δραστηριότητα επεξεργασίας"),
            FieldSpec("role", "Ιδιότητα", "enum", True, (("controller", "Υπεύθυνος επεξεργασίας"),
                      ("joint", "Από κοινού υπεύθυνος"), ("processor", "Εκτελών την επεξεργασία"))),
            FieldSpec("purposes", "Σκοποί", "longtext", True),
            FieldSpec("subjects", "Κατηγορίες υποκειμένων", required=True),
            FieldSpec("data_categories", "Κατηγορίες δεδομένων", "longtext", True),
            FieldSpec("legal_basis", "Νομική βάση", "enum", True, LEGAL_BASES),
            FieldSpec("legal_basis_reason", "Αιτιολόγηση νομικής βάσης", "longtext", True),
            FieldSpec("art9", "Ειδικές κατηγορίες (Άρθρο 9)", "enum", False, ART9),
            FieldSpec("recipients", "Αποδέκτες"),
            FieldSpec("transfer", "Διαβιβάσεις εκτός ΕΟΧ", "enum", False, TRANSFER),
            FieldSpec("retention", "Προθεσμία διαγραφής", required=True),
            FieldSpec("security", "Τεχνικά και οργανωτικά μέτρα", "longtext"),
            FieldSpec("dpia", "Απαιτείται ΕΑΠΔ;", "enum", False, YES_NO_TBD),
            owner(), review_date(), notes()),
    workflow=document_workflow(LEGAL_DECIDE),
    description="Η νομική βάση ισχύει μόνο αφού εγκριθεί από άλλο πρόσωπο με νομική αρμοδιότητα.",
)

INVENTORY = RegisterSpec(
    id="gdpr_inventory", label="Απογραφή και ταξινόμηση προσωπικών δεδομένων", framework="gdpr",
    requirements=("GDPR-30", "GDPR-32", "GDPR-9"),
    fields=(title("Σύστημα / πηγή δεδομένων"), FieldSpec("data_categories", "Κατηγορίες δεδομένων", "longtext", True),
            FieldSpec("classification", "Ταξινόμηση", "enum", True, CLASSIFICATION),
            FieldSpec("special", "Περιέχει ειδικές κατηγορίες (Άρθρο 9);", "bool"),
            FieldSpec("location", "Τοποθεσία / πάροχος φιλοξενίας"), FieldSpec("retention", "Διατήρηση"),
            owner(), notes()),
    workflow=register_workflow(),
)

DSR = RegisterSpec(
    id="gdpr_dsr", label="Αιτήματα υποκειμένων (Άρθρα 12–22)", framework="gdpr", sensitive=True,
    requirements=("GDPR-12", "GDPR-15", "GDPR-16", "GDPR-17", "GDPR-18", "GDPR-20", "GDPR-21"),
    fields=(title("Σύντομη περιγραφή (χωρίς στοιχεία ταυτότητας)"),
            FieldSpec("right", "Δικαίωμα", "enum", True, RIGHTS),
            FieldSpec("received_at", "Ημερομηνία παραλαβής", "datetime", True),
            FieldSpec("channel", "Κανάλι", "enum", False, (("email", "E-mail"), ("form", "Φόρμα"),
                      ("post", "Ταχυδρομείο"), ("other", "Άλλο"))),
            FieldSpec("requester_ref", "Αναγνωριστικό αιτούντος (ελάχιστο απαραίτητο)", personal=True, max_length=200),
            FieldSpec("identity_verified", "Επαληθεύτηκε η ταυτότητα;", "bool"),
            FieldSpec("assignee", "Ανάθεση σε (ρόλος)"), FieldSpec("outcome", "Έκβαση", "longtext", personal=True),
            notes()),
    workflow=Workflow(
        initial="received",
        states={"received": "Παραλήφθηκε", "validating": "Επαλήθευση ταυτότητας / εγκυρότητας",
                "in_progress": "Σε εκτέλεση", "extended": "Παράταση (Άρθρο 12(3))",
                "completed": "Ολοκληρώθηκε", "rejected": "Απορρίφθηκε (αιτιολογημένα)"},
        transitions={
            "received": (Transition("validating", SENSITIVE, "Έναρξη επαλήθευσης"),),
            "validating": (Transition("in_progress", SENSITIVE, "Έγκυρο — ανάθεση"),
                           Transition("rejected", LEGAL_DECIDE, "Απόρριψη (π.χ. προδήλως αβάσιμο)")),
            "in_progress": (Transition("completed", SENSITIVE, "Ολοκλήρωση"),
                            Transition("extended", LEGAL_DECIDE, "Παράταση με ενημέρωση του υποκειμένου")),
            "extended": (Transition("completed", SENSITIVE, "Ολοκλήρωση"),),
        },
        final=("completed", "rejected"),
        deadlines=(
            Deadline("dsr_response", ("extended", "completed", "rejected"), 30 * 24, "received_at",
                     "Απάντηση εντός ενός μηνός (υπολογίζεται ως 30 ημέρες)", "GDPR Άρθρο 12(3)"),
            Deadline("dsr_response_extended", ("completed",), 90 * 24, "received_at",
                     "Παράταση έως δύο επιπλέον μήνες (σύνολο ~90 ημέρες)", "GDPR Άρθρο 12(3)", applies_in=("extended",)),
        ),
    ),
    retention_days=3 * 365,
)

BREACH = RegisterSpec(
    id="gdpr_breach", label="Παραβιάσεις δεδομένων (Άρθρα 33–34)", framework="gdpr", sensitive=True,
    requirements=("GDPR-33", "GDPR-34"),
    fields=(title("Σύντομος τίτλος"), FieldSpec("detected_at", "Πότε έγινε γνωστή", "datetime", True),
            FieldSpec("description", "Περιγραφή (χωρίς τα ίδια τα δεδομένα)", "longtext", True),
            FieldSpec("data_categories", "Κατηγορίες δεδομένων"), FieldSpec("subjects_estimate", "Εκτίμηση πλήθους υποκειμένων", "int"),
            FieldSpec("risk", "Πιθανός κίνδυνος", "enum", True, (("unlikely", "Μάλλον όχι κίνδυνος"), ("risk", "Κίνδυνος"),
                      ("high", "Υψηλός κίνδυνος"))),
            FieldSpec("nexguard_incident", "Συνδεδεμένο περιστατικό NexGuard (id)", "int"),
            FieldSpec("dpa_notified_at", "Γνωστοποίηση στην ΑΠΔΠΧ", "datetime"),
            FieldSpec("subjects_informed", "Ενημερώθηκαν τα υποκείμενα (Άρθρο 34);", "bool"),
            FieldSpec("measures", "Μέτρα αντιμετώπισης", "longtext"), notes()),
    workflow=Workflow(
        initial="assessing",
        states={"assessing": "Αξιολόγηση", "notified": "Γνωστοποιήθηκε στην εποπτική αρχή",
                "not_notifiable": "Δεν απαιτείται γνωστοποίηση (τεκμηριωμένα)", "closed": "Έκλεισε"},
        transitions={
            "assessing": (Transition("notified", SENSITIVE, "Καταγραφή γνωστοποίησης"),
                          Transition("not_notifiable", LEGAL_DECIDE, "Απόφαση: δεν απαιτείται", four_eyes=True)),
            "notified": (Transition("closed", SENSITIVE, "Κλείσιμο"),),
            "not_notifiable": (Transition("closed", SENSITIVE, "Κλείσιμο"),),
        },
        final=("closed",),
        deadlines=(Deadline("breach_dpa", ("notified", "not_notifiable", "closed"), 72, "detected_at",
                            "Γνωστοποίηση εντός 72 ωρών από τη γνώση, όπου απαιτείται", "GDPR Άρθρο 33(1)"),),
    ),
    retention_days=5 * 365,
)

DPIA = RegisterSpec(
    id="gdpr_dpia", label="Εκτιμήσεις αντικτύπου (ΕΑΠΔ, Άρθρο 35)", framework="gdpr",
    requirements=("GDPR-35",),
    fields=(title("Επεξεργασία που εκτιμάται"), FieldSpec("processing_ref", "Δραστηριότητα (id αρχείου)", "int"),
            FieldSpec("description", "Συστηματική περιγραφή και σκοποί", "longtext", True),
            FieldSpec("necessity", "Αναγκαιότητα και αναλογικότητα", "longtext", True),
            FieldSpec("risks", "Κίνδυνοι για δικαιώματα και ελευθερίες", "longtext", True),
            FieldSpec("measures", "Μέτρα αντιμετώπισης", "longtext", True),
            FieldSpec("residual_risk", "Υπολειπόμενος κίνδυνος", "enum", True, (("low", "Χαμηλός"), ("medium", "Μεσαίος"),
                      ("high", "Υψηλός — εξέταση προηγούμενης διαβούλευσης (Άρθρο 36)"))),
            FieldSpec("dpo_opinion", "Γνώμη ΥΠΔ", "longtext"), review_date(), notes()),
    workflow=document_workflow(LEGAL_DECIDE),
)

PROCESSORS = RegisterSpec(
    id="gdpr_processors", label="Εκτελούντες, υπεκτελούντες και συμβάσεις (Άρθρο 28)", framework="gdpr",
    requirements=("GDPR-28",),
    fields=(title("Εκτελών / υπεκτελών"), FieldSpec("kind", "Είδος", "enum", True, (("processor", "Εκτελών"),
            ("subprocessor", "Υπεκτελών"))), FieldSpec("service", "Υπηρεσία", required=True),
            FieldSpec("dpa_signed", "Σύμβαση Άρθρου 28 υπογεγραμμένη;", "bool"),
            FieldSpec("dpa_date", "Ημερομηνία σύμβασης", "date"), FieldSpec("location", "Χώρες επεξεργασίας"),
            FieldSpec("transfer", "Μηχανισμός διαβίβασης", "enum", False, TRANSFER), review_date(), notes()),
    workflow=register_workflow(),
)

TRANSFERS = RegisterSpec(
    id="gdpr_transfers", label="Διεθνείς διαβιβάσεις (Άρθρα 44–49)", framework="gdpr",
    requirements=("GDPR-44",),
    fields=(title("Αποδέκτης"), FieldSpec("country", "Τρίτη χώρα", required=True),
            FieldSpec("mechanism", "Μηχανισμός", "enum", True, TRANSFER),
            FieldSpec("tia", "Εκτίμηση αντικτύπου διαβίβασης ολοκληρώθηκε;", "bool"),
            FieldSpec("safeguards", "Συμπληρωματικά μέτρα", "longtext"), review_date(), notes()),
    workflow=register_workflow(),
)

NOTICES = RegisterSpec(
    id="gdpr_notices", label="Ενημερώσεις απορρήτου και πολιτικές (εκδόσεις)", framework="gdpr",
    requirements=("GDPR-12", "GDPR-13"),
    fields=(title("Ενημέρωση / πολιτική"), FieldSpec("audience", "Κοινό", "enum", True, (("customers", "Πελάτες / χρήστες"),
            ("employees", "Εργαζόμενοι"), ("candidates", "Υποψήφιοι"), ("other", "Άλλο"))),
            FieldSpec("version", "Έκδοση", required=True, max_length=20), FieldSpec("url", "Δημοσιευμένη διεύθυνση", "url"),
            FieldSpec("changes", "Αλλαγές από την προηγούμενη έκδοση", "longtext"), notes()),
    workflow=document_workflow(LEGAL_DECIDE),
)

CONSENTS = RegisterSpec(
    id="gdpr_consent", label="Μηχανισμοί συγκατάθεσης (όπου η βάση είναι συγκατάθεση)", framework="gdpr",
    requirements=("GDPR-7",),
    fields=(title("Σκοπός"), FieldSpec("mechanism", "Πώς δίνεται", "longtext", True),
            FieldSpec("withdrawal", "Πώς ανακαλείται (εξίσου εύκολα)", "longtext", True),
            FieldSpec("records", "Πού τηρείται η απόδειξη"), notes()),
    workflow=register_workflow(),
    description="Καταγράφονται μηχανισμοί, όχι ατομικές συγκαταθέσεις (ελαχιστοποίηση).",
)

RETENTION = RegisterSpec(
    id="gdpr_retention", label="Πρόγραμμα διατήρησης δεδομένων", framework="gdpr",
    requirements=("GDPR-5.1.E",),
    fields=(title("Κατηγορία δεδομένων"), FieldSpec("period", "Περίοδος διατήρησης", required=True),
            FieldSpec("basis", "Αιτιολογία / νομική υποχρέωση"), FieldSpec("method", "Τρόπος διαγραφής"), owner(), notes()),
    workflow=register_workflow(),
)

DPO_REG = RegisterSpec(
    id="gdpr_dpo", label="Υπεύθυνος Προστασίας Δεδομένων (Άρθρα 37–39)", framework="gdpr",
    requirements=("GDPR-37",),
    fields=(title("Ορισμός ΥΠΔ"), FieldSpec("name", "Ονοματεπώνυμο", personal=True, max_length=120),
            FieldSpec("contact", "Στοιχεία επικοινωνίας (δημοσιευμένα)", max_length=200),
            FieldSpec("appointed_at", "Ημερομηνία ορισμού", "date"),
            FieldSpec("authority_notified", "Γνωστοποιήθηκε στην ΑΠΔΠΧ;", "bool"), notes()),
    workflow=register_workflow(),
)

FRAMEWORK = Framework(
    id="gdpr", name="Γενικός Κανονισμός για την Προστασία Δεδομένων", short="GDPR", jurisdiction="EU",
    instrument="Κανονισμός (ΕΕ) 2016/679", official_source=SOURCE,
    facts=(
        FactSpec("processes_personal_data", "Επεξεργάζεται ο οργανισμός δεδομένα προσωπικού χαρακτήρα;"),
        FactSpec("established_in_eu", "Έχει εγκατάσταση στην ΕΕ;"),
        FactSpec("targets_eu_subjects", "Προσφέρει αγαθά/υπηρεσίες ή παρακολουθεί συμπεριφορά προσώπων στην ΕΕ;"),
        FactSpec("public_authority", "Είναι δημόσια αρχή ή φορέας;"),
        FactSpec("large_scale_monitoring", "Βασική δραστηριότητα: τακτική και συστηματική παρακολούθηση σε μεγάλη κλίμακα;"),
        FactSpec("large_scale_special", "Βασική δραστηριότητα: ειδικές κατηγορίες ή ποινικά δεδομένα σε μεγάλη κλίμακα;"),
        FactSpec("transfers_outside_eea", "Διαβιβάζονται δεδομένα εκτός ΕΟΧ (π.χ. πάροχοι AI/cloud);"),
        FactSpec("uses_consent", "Χρησιμοποιείται συγκατάθεση ως νομική βάση για κάποια επεξεργασία;"),
        FactSpec("employees", "Αριθμός εργαζομένων", "int"),
    ),
    applicability={"all": [{"fact": "processes_personal_data", "eq": True},
                           {"any": [{"fact": "established_in_eu", "eq": True},
                                    {"fact": "targets_eu_subjects", "eq": True}]}]},
    applicability_note="Άρθρα 2–3: επεξεργασία προσωπικών δεδομένων από εγκατάσταση στην ΕΕ ή στόχευση προσώπων στην ΕΕ.",
    registers=(ROPA, INVENTORY, DSR, BREACH, DPIA, PROCESSORS, TRANSFERS, NOTICES, CONSENTS, RETENTION, DPO_REG),
    timeline=(("2016-05-24", "Έναρξη ισχύος"), ("2018-05-25", "Εφαρμογή")),
)
