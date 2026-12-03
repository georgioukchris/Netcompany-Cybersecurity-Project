"""EU AI Act — Regulation (EU) 2024/1689, as amended by the Digital Omnibus on AI (in force 27 July 2026:
high-risk obligations for Annex III systems from 2 December 2027, for Annex I products from 2 August 2028).

Classification is never automatic. The register records the intended purpose and what the system really
does, a proposed classification with its reasoning, and the legal approval (four-eyes). Using AI does not
make a system high-risk: Annex III point 4 (employment, workers management: recruitment, decisions on
work relationships, task allocation by behaviour or traits, monitoring and evaluating performance and
behaviour) is the line NexGuard must not cross, which is why the employee-privacy module forbids those
purposes.
"""
from __future__ import annotations

from compliance.frameworks._common import document_workflow, notes, owner, register_workflow, review_date, title
from compliance.model import (LEGAL_DECIDE, SENSITIVE, FactSpec, FieldSpec, Framework, RegisterSpec,
                              Transition, Workflow)

SOURCE = "https://eur-lex.europa.eu/eli/reg/2024/1689/oj"
ROLE = (("provider", "Πάροχος (Άρθρο 3(3))"), ("deployer", "Φορέας εφαρμογής (Άρθρο 3(4))"),
        ("both", "Πάροχος και φορέας εφαρμογής"), ("importer_distributor", "Εισαγωγέας / διανομέας"))
CLASS = (("prohibited", "Απαγορευμένη πρακτική (Άρθρο 5)"), ("high_risk_annex3", "Υψηλού κινδύνου — Παράρτημα III"),
         ("high_risk_annex1", "Υψηλού κινδύνου — Παράρτημα I (προϊόν)"),
         ("art6_3_exception", "Παράρτημα III αλλά όχι υψηλού κινδύνου (Άρθρο 6(3), τεκμηριωμένα)"),
         ("transparency", "Υποχρεώσεις διαφάνειας (Άρθρο 50)"), ("minimal", "Ελάχιστος κίνδυνος"),
         ("not_ai", "Δεν είναι σύστημα AI κατά το Άρθρο 3(1)"), ("tbd", "Υπό εκτίμηση"))

SYSTEMS = RegisterSpec(
    id="ai_systems", label="Μητρώο συστημάτων AI και ταξινόμηση", framework="ai_act",
    requirements=("AIA-3.1", "AIA-5", "AIA-6", "AIA-26", "AIA-50"),
    fields=(title("Σύστημα"), FieldSpec("role", "Ρόλος του οργανισμού", "enum", True, ROLE),
            FieldSpec("provider", "Πάροχος / μοντέλο (π.χ. Gemini μέσω NexGuard)"),
            FieldSpec("intended_purpose", "Προβλεπόμενος σκοπός", "longtext", True),
            FieldSpec("actual_function", "Τι κάνει πραγματικά (λειτουργίες, δεδομένα εισόδου / εξόδου)", "longtext", True),
            FieldSpec("affects_workers", "Χρησιμοποιείται για αποφάσεις / αξιολόγηση εργαζομένων;", "bool"),
            FieldSpec("prohibited_check", "Έλεγχος απαγορευμένων πρακτικών (Άρθρο 5), π.χ. αναγνώριση συναισθημάτων στον χώρο εργασίας", "longtext", True),
            FieldSpec("classification", "Προτεινόμενη ταξινόμηση", "enum", True, CLASS),
            FieldSpec("reasoning", "Αιτιολόγηση ταξινόμησης", "longtext", True),
            FieldSpec("human_oversight", "Ανθρώπινη εποπτεία (ποιος, πώς μπορεί να παρέμβει)", "longtext"),
            FieldSpec("transparency", "Ενημέρωση χρηστών / επισήμανση περιεχομένου", "longtext"),
            FieldSpec("documentation", "Τεχνική τεκμηρίωση (σύνδεσμος)", "url"), owner(), review_date(), notes()),
    workflow=document_workflow(LEGAL_DECIDE),
    description="Η ταξινόμηση ισχύει μόνο μετά από νομική έγκριση από άλλο πρόσωπο.")

MODELS = RegisterSpec(
    id="ai_models", label="Μοντέλα και πάροχοι AI", framework="ai_act", requirements=("AIA-53", "AIA-26"),
    fields=(title("Μοντέλο"), FieldSpec("provider", "Πάροχος", required=True),
            FieldSpec("gpai", "Μοντέλο γενικού σκοπού (GPAI);", "bool"),
            FieldSpec("contract", "Όροι / σύμβαση / DPA", "url"), FieldSpec("data_location", "Τοποθεσία επεξεργασίας"),
            FieldSpec("pseudonymized", "Τα δεδομένα ψευδωνυμοποιούνται πριν την αποστολή (NexGuard);", "bool"),
            review_date(), notes()),
    workflow=register_workflow())

LITERACY = RegisterSpec(
    id="ai_literacy", label="Γραμματισμός AI (Άρθρο 4)", framework="ai_act", requirements=("AIA-4",),
    fields=(title("Δράση εκπαίδευσης"), FieldSpec("audience", "Ομάδα", required=True), FieldSpec("held_on", "Ημερομηνία", "date", True),
            FieldSpec("participants", "Πλήθος", "int"), FieldSpec("content", "Περιεχόμενο", "longtext"), notes()),
    workflow=register_workflow())

AI_INCIDENTS = RegisterSpec(
    id="ai_incidents", label="Περιστατικά σχετικά με AI", framework="ai_act", sensitive=True,
    requirements=("AIA-73", "AIA-26"),
    fields=(title("Περιστατικό"), FieldSpec("system", "Σύστημα AI", required=True),
            FieldSpec("occurred_at", "Πότε", "datetime", True), FieldSpec("serious", "Σοβαρό περιστατικό (Άρθρο 3(49));", "bool"),
            FieldSpec("description", "Περιγραφή", "longtext", True), FieldSpec("actions", "Ενέργειες", "longtext"), notes()),
    workflow=Workflow(initial="open", states={"open": "Ανοιχτό", "reported": "Αναφέρθηκε", "closed": "Έκλεισε"},
                      transitions={"open": (Transition("reported", SENSITIVE, "Αναφορά"), Transition("closed", SENSITIVE, "Κλείσιμο")),
                                   "reported": (Transition("closed", SENSITIVE, "Κλείσιμο"),)},
                      final=("closed",)),
    retention_days=5 * 365)

FRAMEWORK = Framework(
    id="ai_act", name="Κανονισμός για την Τεχνητή Νοημοσύνη (AI Act)", short="AI Act", jurisdiction="EU",
    instrument="Κανονισμός (ΕΕ) 2024/1689 (όπως τροποποιήθηκε με το Digital Omnibus on AI)", official_source=SOURCE,
    facts=(FactSpec("uses_ai_systems", "Χρησιμοποιεί συστήματα AI στο πλαίσιο επαγγελματικής δραστηριότητας;"),
           FactSpec("places_ai_on_market", "Διαθέτει στην αγορά / θέτει σε λειτουργία συστήματα AI με το όνομά του;"),
           FactSpec("ai_for_workers", "Χρησιμοποιεί AI για πρόσληψη, αποφάσεις εργασιακής σχέσης ή αξιολόγηση εργαζομένων;")),
    applicability={"any": [{"fact": "uses_ai_systems", "eq": True}, {"fact": "places_ai_on_market", "eq": True}]},
    applicability_note="Άρθρο 2: πάροχοι και φορείς εφαρμογής συστημάτων AI. Οι υποχρεώσεις εξαρτώνται από ρόλο και ταξινόμηση.",
    registers=(SYSTEMS, MODELS, LITERACY, AI_INCIDENTS),
    roles_note="Το NexGuard Secure AI Chat χρησιμοποιεί μοντέλο τρίτου (π.χ. Gemini): ο οργανισμός είναι συνήθως φορέας εφαρμογής "
               "(deployer). Οι κανόνες DLP του NexGuard είναι ντετερμινιστικοί και η κατάταξή τους ως «σύστημα AI» εξετάζεται χωριστά.",
    timeline=(("2024-08-01", "Έναρξη ισχύος"), ("2025-02-02", "Απαγορευμένες πρακτικές (Άρθρο 5) και γραμματισμός AI (Άρθρο 4)"),
              ("2025-08-02", "Μοντέλα γενικού σκοπού, διακυβέρνηση, κυρώσεις"),
              ("2026-07-27", "Ισχύς του Digital Omnibus on AI"),
              ("2026-08-02", "Γενική εφαρμογή (εκτός όσων μετατέθηκαν)"),
              ("2027-12-02", "Υψηλού κινδύνου — Παράρτημα III (μετά το Omnibus)"),
              ("2028-08-02", "Υψηλού κινδύνου — Παράρτημα I (μετά το Omnibus)")),
)
