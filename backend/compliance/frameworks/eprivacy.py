"""ePrivacy — Directive 2002/58/EC, in Greece Law 3471/2006 (Article 4: confidentiality of communications;
Article 4(5), as replaced by Law 4070/2012: storing / accessing information on terminal equipment).

Relevant to NexGuard because its browser extension reads what is typed into AI sites and stores a
credential on the device. Whether and how these provisions apply to employer-managed devices and to the
employer's own systems is a legal question: the module records the facts and the decision, it does not
answer it.
"""
from __future__ import annotations

from compliance.frameworks._common import document_workflow, notes, review_date, title
from compliance.model import LEGAL_DECIDE, FactSpec, FieldSpec, Framework, RegisterSpec

TERMINAL = RegisterSpec(
    id="eprivacy_terminal_access", label="Πρόσβαση / αποθήκευση στον τερματικό εξοπλισμό", framework="eprivacy",
    requirements=("EPRIV-5.3", "GR3471-4.5"),
    fields=(title("Λογισμικό / μηχανισμός (π.χ. NexGuard extension)"),
            FieldSpec("stores", "Τι αποθηκεύει στη συσκευή", "longtext", True),
            FieldSpec("reads", "Σε τι αποκτά πρόσβαση", "longtext", True),
            FieldSpec("devices", "Συσκευές", "enum", True, (("managed", "Εταιρικές, διαχειριζόμενες"),
                      ("byod", "Προσωπικές (BYOD)"), ("mixed", "Μικτό"))),
            FieldSpec("necessity", "Αυστηρά αναγκαίο για υπηρεσία που ζητήθηκε; Αιτιολόγηση", "longtext", True),
            FieldSpec("information", "Πώς ενημερώνεται ο χρήστης", "longtext", True),
            FieldSpec("consent", "Συγκατάθεση ή άλλη νόμιμη βάση (νομική απόφαση)", "longtext"),
            review_date(), notes()),
    workflow=document_workflow(LEGAL_DECIDE),
)

FRAMEWORK = Framework(
    id="eprivacy", name="Απόρρητο ηλεκτρονικών επικοινωνιών (ePrivacy)", short="ePrivacy / ν. 3471/2006",
    jurisdiction="EU", instrument="Οδηγία 2002/58/ΕΚ — ν. 3471/2006 (ΦΕΚ Α' 133/28.06.2006)",
    official_source="https://eur-lex.europa.eu/eli/dir/2002/58/oj",
    facts=(FactSpec("accesses_terminal_equipment", "Αποθηκεύει ή διαβάζει πληροφορίες σε συσκευές χρηστών (π.χ. browser extension);"),
           FactSpec("provides_public_ecs", "Παρέχει διαθέσιμες στο κοινό υπηρεσίες ηλεκτρονικών επικοινωνιών;")),
    applicability={"any": [{"fact": "accesses_terminal_equipment", "eq": True},
                           {"fact": "provides_public_ecs", "eq": True}]},
    applicability_note="Άρθρο 5(3) της Οδηγίας / άρθρο 4 παρ. 5 ν. 3471/2006 για πρόσβαση σε τερματικό εξοπλισμό· "
                       "τα υπόλοιπα άρθρα κυρίως για παρόχους. Η εφαρμογή σε εταιρικές συσκευές απαιτεί νομική εκτίμηση.",
    registers=(TERMINAL,),
    depends_on=("gdpr",),
    timeline=(("2002-07-31", "Δημοσίευση / έναρξη ισχύος της Οδηγίας"), ("2006-06-28", "ν. 3471/2006 (ΦΕΚ Α' 133)")),
)
