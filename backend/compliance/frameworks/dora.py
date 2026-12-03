"""DORA — Regulation (EU) 2022/2554 (digital operational resilience of the financial sector).

Optional module: active only for financial entities of Article 2 and only when switched on (`optional`).
Major-incident reporting time limits are set by delegated / implementing acts; the defaults below are
placeholders the tenant must confirm (they are configurable, and shown as such).
"""
from __future__ import annotations

from compliance.frameworks._common import (RISK, document_workflow, notes, owner, register_workflow, review_date,
                                           title, verified_workflow)
from compliance.model import (LEGAL_DECIDE, SENSITIVE, FactSpec, FieldSpec, Framework, RegisterSpec, Transition,
                              Workflow)

SOURCE = "https://eur-lex.europa.eu/eli/reg/2022/2554/oj"

ICT_RISKS = RegisterSpec(
    id="dora_ict_risks", label="Μητρώο κινδύνων ΤΠΕ", framework="dora", requirements=("DORA-6",),
    fields=(title("Κίνδυνος ΤΠΕ"), FieldSpec("function", "Κρίσιμη ή σημαντική λειτουργία"),
            FieldSpec("level", "Επίπεδο", "enum", True, RISK), FieldSpec("measures", "Μέτρα", "longtext"), owner(), review_date()),
    workflow=register_workflow())

ICT_ASSETS = RegisterSpec(
    id="dora_ict_assets", label="Απογραφή στοιχείων ΤΠΕ", framework="dora", requirements=("DORA-8",),
    fields=(title("Στοιχείο ΤΠΕ"), FieldSpec("supports", "Υποστηριζόμενες λειτουργίες"),
            FieldSpec("criticality", "Κρισιμότητα", "enum", True, RISK), owner(), notes()),
    workflow=register_workflow())

THIRD_PARTIES = RegisterSpec(
    id="dora_third_parties", label="Μητρώο πληροφοριών τρίτων παρόχων ΤΠΕ", framework="dora",
    requirements=("DORA-28", "DORA-30"),
    fields=(title("Πάροχος ΤΠΕ"), FieldSpec("service", "Υπηρεσία", required=True),
            FieldSpec("critical_function", "Υποστηρίζει κρίσιμη ή σημαντική λειτουργία;", "bool"),
            FieldSpec("contract_ok", "Η σύμβαση περιέχει τις διατάξεις του Άρθρου 30;", "bool"),
            FieldSpec("assessment", "Αξιολόγηση πριν τη σύναψη", "longtext"),
            FieldSpec("exit_strategy", "Στρατηγική εξόδου", "longtext"), review_date(), notes()),
    workflow=document_workflow(LEGAL_DECIDE))

INCIDENTS = RegisterSpec(
    id="dora_incidents", label="Περιστατικά ΤΠΕ", framework="dora", sensitive=True, requirements=("DORA-17", "DORA-19"),
    fields=(title("Περιστατικό"), FieldSpec("detected_at", "Ανίχνευση", "datetime", True),
            FieldSpec("major", "Μείζον κατά τα κριτήρια ταξινόμησης;", "enum", True, (("yes", "Ναι"), ("no", "Όχι"), ("tbd", "Υπό εκτίμηση"))),
            FieldSpec("nexguard_incident", "Περιστατικό NexGuard (id)", "int"),
            FieldSpec("description", "Περιγραφή", "longtext", True), notes()),
    workflow=Workflow(initial="classifying",
                      states={"classifying": "Ταξινόμηση", "initial_sent": "Αρχική κοινοποίηση", "intermediate_sent": "Ενδιάμεση έκθεση",
                              "final_sent": "Τελική έκθεση", "not_major": "Όχι μείζον"},
                      transitions={"classifying": (Transition("initial_sent", SENSITIVE, "Αρχική κοινοποίηση"),
                                                   Transition("not_major", LEGAL_DECIDE, "Όχι μείζον", four_eyes=True)),
                                   "initial_sent": (Transition("intermediate_sent", SENSITIVE, "Ενδιάμεση έκθεση"),),
                                   "intermediate_sent": (Transition("final_sent", SENSITIVE, "Τελική έκθεση"),)},
                      final=("final_sent", "not_major")),
    retention_days=5 * 365)

TESTS = RegisterSpec(
    id="dora_resilience_tests", label="Δοκιμές ψηφιακής επιχειρησιακής ανθεκτικότητας", framework="dora",
    requirements=("DORA-24",),
    fields=(title("Δοκιμή"), FieldSpec("kind", "Είδος", "enum", True, (("vuln_scan", "Σάρωση ευπαθειών"),
            ("pentest", "Δοκιμή διείσδυσης"), ("scenario", "Σενάριο"), ("tlpt", "TLPT (Άρθρο 26)"))),
            FieldSpec("performed_on", "Ημερομηνία", "date", True), FieldSpec("result", "Αποτέλεσμα", "longtext", True), owner()),
    workflow=verified_workflow())

RECOVERY = RegisterSpec(
    id="dora_recovery", label="Συνέχεια, αντίγραφα και ανάκαμψη ΤΠΕ", framework="dora", requirements=("DORA-11", "DORA-12"),
    fields=(title("Σχέδιο / δοκιμή"), FieldSpec("rto", "RTO"), FieldSpec("rpo", "RPO"),
            FieldSpec("tested_on", "Τελευταία δοκιμή", "date"), FieldSpec("result", "Αποτέλεσμα", "longtext"), owner(), review_date()),
    workflow=verified_workflow())

FRAMEWORK = Framework(
    id="dora", name="Ψηφιακή επιχειρησιακή ανθεκτικότητα (DORA)", short="DORA", jurisdiction="EU",
    instrument="Κανονισμός (ΕΕ) 2022/2554", official_source=SOURCE,
    facts=(FactSpec("financial_entity", "Χρηματοπιστωτική οντότητα του Άρθρου 2 DORA;"),
           FactSpec("ict_tpp_to_financial", "Τρίτος πάροχος ΤΠΕ σε χρηματοπιστωτικές οντότητες;")),
    applicability={"fact": "financial_entity", "eq": True},
    applicability_note="Άρθρο 2: χρηματοπιστωτικές οντότητες. Οι πάροχοι ΤΠΕ προς αυτές έχουν κυρίως συμβατικές υποχρεώσεις "
                       "(Άρθρο 30) μέσω των πελατών τους.",
    registers=(ICT_RISKS, ICT_ASSETS, THIRD_PARTIES, INCIDENTS, TESTS, RECOVERY),
    optional=True, sector="financial",
    timeline=(("2023-01-16", "Έναρξη ισχύος"), ("2025-01-17", "Εφαρμογή")),
)
