"""Greek employee privacy — Law 4624/2019 (Article 27, employment context) on top of the GDPR, with the
guidance of the Hellenic DPA. Built for NexGuard's own situation: it monitors AI-related security events
on employees' work.

What NexGuard may be used for is fixed here, in code, not left to configuration:
  * cybersecurity monitoring and DLP incident detection: registrable purposes;
  * employee performance evaluation, behavioural profiling, productivity scoring: NOT registrable
    (PROHIBITED_PURPOSES): the register refuses them and nothing in NexGuard computes them.
DLP incidents are never input to automated employment decisions; looking at one person's events beyond
the normal incident queue needs an authorised investigation (four-eyes, AUTHORIZE_INVESTIGATION).
"""
from __future__ import annotations

from compliance.frameworks._common import document_workflow, notes, owner, review_date, title
from compliance.model import (AUTHORIZE_INVESTIGATION, LEGAL_DECIDE, SENSITIVE, FactSpec, FieldSpec,
                              Framework, RegisterSpec, Transition, Workflow)

SOURCE = "https://www.et.gr/"          # Government Gazette (ΦΕΚ Α' 137/29.08.2019)

ALLOWED_PURPOSES = (("cybersecurity_monitoring", "Παρακολούθηση κυβερνοασφάλειας"),
                    ("dlp_incident_detection", "Ανίχνευση περιστατικών διαρροής δεδομένων (DLP)"),
                    ("incident_investigation", "Διερεύνηση συγκεκριμένου περιστατικού (με εξουσιοδότηση)"),
                    ("legal_obligation", "Συμμόρφωση με έννομη υποχρέωση"))
# Never registrable, whatever the configuration: see module docstring.
PROHIBITED_PURPOSES = {"employee_performance_evaluation": "Αξιολόγηση απόδοσης εργαζομένων",
                       "behavioral_profiling": "Κατάρτιση συμπεριφορικού προφίλ",
                       "productivity_scoring": "Βαθμολόγηση παραγωγικότητας",
                       "automated_employment_decision": "Αυτοματοποιημένες αποφάσεις εργασιακής σχέσης"}

PURPOSES = RegisterSpec(
    id="gr_monitoring_purposes", label="Μητρώο σκοπών παρακολούθησης", framework="gr_employee_privacy",
    requirements=("GR4624-27", "GDPR-5.1.B", "GDPR-5.1.C"),
    fields=(title("Σκοπός"), FieldSpec("category", "Κατηγορία", "enum", True, ALLOWED_PURPOSES),
            FieldSpec("legal_basis", "Νομική βάση και αιτιολόγηση", "longtext", True),
            FieldSpec("data_collected", "Ποια δεδομένα συλλέγονται (ελάχιστα)", "longtext", True),
            FieldSpec("not_collected", "Τι ρητά ΔΕΝ συλλέγεται", "longtext"),
            FieldSpec("retention", "Διατήρηση", required=True),
            FieldSpec("access", "Ποιοι ρόλοι έχουν πρόσβαση", required=True),
            FieldSpec("proportionality_ref", "Εκτίμηση αναλογικότητας (id)", "int"), review_date(), notes()),
    workflow=document_workflow(LEGAL_DECIDE),
    description="Η αξιολόγηση απόδοσης, το προφίλ συμπεριφοράς και η βαθμολόγηση παραγωγικότητας δεν "
                "μπορούν να καταχωριστούν ως σκοποί: το NexGuard δεν τα υποστηρίζει.",
)

NOTICES = RegisterSpec(
    id="gr_employee_notices", label="Ενημερώσεις εργαζομένων για την παρακολούθηση", framework="gr_employee_privacy",
    requirements=("GR4624-27", "GDPR-13", "EPRIV-5.3"),
    fields=(title("Ενημέρωση"), FieldSpec("version", "Έκδοση", required=True, max_length=20),
            FieldSpec("covers", "Τι καλύπτει (extension, AI chat, περιστατικά, διατήρηση, δικαιώματα)", "longtext", True),
            FieldSpec("delivered_via", "Πώς γνωστοποιήθηκε"), FieldSpec("url", "Διεύθυνση", "url"),
            FieldSpec("effective_from", "Ισχύει από", "date"), notes()),
    workflow=document_workflow(LEGAL_DECIDE),
)

AI_POLICY = RegisterSpec(
    id="gr_ai_usage_policy", label="Πολιτική χρήσης εργαλείων AI από εργαζομένους", framework="gr_employee_privacy",
    requirements=("GR4624-27", "AIA-4"),
    fields=(title("Πολιτική"), FieldSpec("version", "Έκδοση", required=True, max_length=20),
            FieldSpec("approved_tools", "Εγκεκριμένα εργαλεία", "longtext"),
            FieldSpec("forbidden_data", "Δεδομένα που δεν επιτρέπεται να εισάγονται", "longtext", True),
            FieldSpec("url", "Διεύθυνση", "url"), FieldSpec("effective_from", "Ισχύει από", "date"), notes()),
    workflow=document_workflow(LEGAL_DECIDE),
)

PROPORTIONALITY = RegisterSpec(
    id="gr_proportionality", label="Εκτιμήσεις αναγκαιότητας και αναλογικότητας", framework="gr_employee_privacy",
    requirements=("GR4624-27", "GDPR-5.1.C", "GDPR-35"),
    fields=(title("Μέτρο παρακολούθησης"), FieldSpec("purpose", "Σκοπός (από το μητρώο)", required=True),
            FieldSpec("necessity", "Γιατί είναι αναγκαίο", "longtext", True),
            FieldSpec("alternatives", "Λιγότερο επεμβατικές εναλλακτικές που εξετάστηκαν", "longtext", True),
            FieldSpec("safeguards", "Εγγυήσεις (ελαχιστοποίηση, πρόσβαση, διατήρηση, ενημέρωση)", "longtext", True),
            FieldSpec("outcome", "Συμπέρασμα", "enum", True, (("proportionate", "Αναλογικό"),
                      ("proportionate_with_changes", "Αναλογικό με αλλαγές"), ("not_proportionate", "Μη αναλογικό"))),
            FieldSpec("worker_representatives", "Ενημέρωση / διαβούλευση με εκπροσώπους εργαζομένων", "longtext"),
            review_date(), notes()),
    workflow=document_workflow(LEGAL_DECIDE),
)

INVESTIGATIONS = RegisterSpec(
    id="gr_investigations", label="Εξουσιοδοτημένες διερευνήσεις", framework="gr_employee_privacy", sensitive=True,
    requirements=("GR4624-27", "GDPR-5.1.C", "GDPR-22"),
    fields=(title("Λόγος (χωρίς ονόματα)"), FieldSpec("incident_ids", "Περιστατικά NexGuard (ids)", max_length=300),
            FieldSpec("subject_ref", "Πρόσωπο που αφορά (ελάχιστο αναγνωριστικό)", personal=True, max_length=200),
            FieldSpec("scope", "Εύρος (δεδομένα, περίοδος)", "longtext", True),
            FieldSpec("period_from", "Από", "date", True), FieldSpec("period_to", "Έως", "date", True),
            FieldSpec("basis", "Αιτιολόγηση εξουσιοδότησης", "longtext"),
            FieldSpec("outcome", "Συμπέρασμα (ανθρώπινη εκτίμηση)", "longtext", personal=True), notes()),
    workflow=Workflow(
        initial="requested",
        states={"requested": "Αίτημα", "authorized": "Εξουσιοδοτήθηκε", "in_progress": "Σε εξέλιξη",
                "closed": "Έκλεισε", "rejected": "Απορρίφθηκε"},
        transitions={
            "requested": (Transition("authorized", AUTHORIZE_INVESTIGATION, "Εξουσιοδότηση", four_eyes=True),
                          Transition("rejected", AUTHORIZE_INVESTIGATION, "Απόρριψη")),
            "authorized": (Transition("in_progress", SENSITIVE, "Έναρξη"),),
            "in_progress": (Transition("closed", SENSITIVE, "Κλείσιμο με ανθρώπινη εκτίμηση"),),
        },
        final=("closed", "rejected"),
    ),
    retention_days=2 * 365,
    description="Καμία αυτοματοποιημένη απόφαση: το συμπέρασμα γράφεται από άνθρωπο και η έναρξη απαιτεί "
                "εξουσιοδότηση από άλλο πρόσωπο.",
)

TRAINING = RegisterSpec(
    id="gr_monitoring_access_reviews", label="Επανεξετάσεις πρόσβασης σε δεδομένα εργαζομένων", framework="gr_employee_privacy",
    requirements=("GR4624-27", "GDPR-32"),
    fields=(title("Επανεξέταση"), FieldSpec("reviewed_on", "Ημερομηνία", "date", True),
            FieldSpec("findings", "Ευρήματα", "longtext", True), FieldSpec("actions", "Ενέργειες", "longtext"), owner()),
    workflow=document_workflow(LEGAL_DECIDE),
)

FRAMEWORK = Framework(
    id="gr_employee_privacy", name="Προστασία δεδομένων εργαζομένων (ν. 4624/2019)", short="ν. 4624/2019",
    jurisdiction="GR", instrument="Νόμος 4624/2019 (ΦΕΚ Α' 137/29.08.2019)", official_source=SOURCE,
    facts=(FactSpec("employees_in_greece", "Απασχολεί εργαζομένους στην Ελλάδα;"),
           FactSpec("monitors_employee_ai_use", "Παρακολουθεί (π.χ. με το NexGuard) τη χρήση AI από εργαζομένους;"),
           FactSpec("worker_representatives", "Υπάρχουν εκπρόσωποι εργαζομένων / σωματείο;")),
    applicability={"all": [{"fact": "employees_in_greece", "eq": True},
                           {"fact": "processes_personal_data", "eq": True}]},
    applicability_note="Επεξεργασία δεδομένων εργαζομένων στην Ελλάδα (ν. 4624/2019, άρθρο 27), πάνω στον GDPR.",
    registers=(PURPOSES, NOTICES, AI_POLICY, PROPORTIONALITY, INVESTIGATIONS, TRAINING),
    depends_on=("gdpr",),
    timeline=(("2019-08-29", "Δημοσίευση και έναρξη ισχύος (ΦΕΚ Α' 137)"),),
)
