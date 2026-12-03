"""Reusable pieces for framework modules: document approval workflow, case workflow, common fields."""
from __future__ import annotations

from compliance.model import (AUTHORIZE_INVESTIGATION, EDIT, LEGAL_DECIDE, VERIFY, FieldSpec, Transition,
                              Workflow)

YES_NO_TBD = (("yes", "Ναι"), ("no", "Όχι"), ("tbd", "Προς εκτίμηση"))
CLASSIFICATION = (("public", "Δημόσιο"), ("internal", "Εσωτερικό"), ("confidential", "Εμπιστευτικό"),
                  ("restricted", "Απόρρητο / περιορισμένο"))
RISK = (("LOW", "Χαμηλός"), ("MEDIUM", "Μεσαίος"), ("HIGH", "Υψηλός"), ("CRITICAL", "Κρίσιμος"))


def title(label: str = "Τίτλος") -> FieldSpec:
    return FieldSpec("title", label, required=True, max_length=200)


def owner() -> FieldSpec:
    return FieldSpec("owner", "Υπεύθυνος (ρόλος / μονάδα)", max_length=120)


def notes() -> FieldSpec:
    return FieldSpec("notes", "Σημειώσεις", "longtext")


def review_date() -> FieldSpec:
    return FieldSpec("review_date", "Επόμενη επανεξέταση", "date")


def document_workflow(approve_permission: str = LEGAL_DECIDE) -> Workflow:
    """Draft -> review -> approved (by someone else) -> retired. For policies, notices, assessments."""
    return Workflow(
        initial="draft",
        states={"draft": "Πρόχειρο", "in_review": "Σε έλεγχο", "approved": "Εγκεκριμένο",
                "rejected": "Απορρίφθηκε", "retired": "Αποσύρθηκε"},
        transitions={
            "draft": (Transition("in_review", EDIT, "Υποβολή για έλεγχο"),),
            "in_review": (Transition("approved", approve_permission, "Έγκριση", four_eyes=True),
                          Transition("rejected", approve_permission, "Απόρριψη"),
                          Transition("draft", EDIT, "Επιστροφή σε πρόχειρο")),
            "rejected": (Transition("draft", EDIT, "Αναθεώρηση"),),
            "approved": (Transition("retired", EDIT, "Απόσυρση"), Transition("draft", EDIT, "Νέα αναθεώρηση")),
        },
        final=("retired",),
    )


def register_workflow() -> Workflow:
    """Inventory entries: active / retired, plus a periodic review (EDIT)."""
    return Workflow(
        initial="active",
        states={"active": "Ενεργό", "retired": "Ανενεργό"},
        transitions={"active": (Transition("retired", EDIT, "Απενεργοποίηση"),),
                     "retired": (Transition("active", EDIT, "Επανενεργοποίηση"),)},
    )


def verified_workflow() -> Workflow:
    """Records that someone must check (e.g. a test result): open -> done -> verified by another person."""
    return Workflow(
        initial="open",
        states={"open": "Ανοιχτό", "done": "Ολοκληρώθηκε", "verified": "Επαληθεύτηκε"},
        transitions={"open": (Transition("done", EDIT, "Ολοκλήρωση"),),
                     "done": (Transition("verified", VERIFY, "Επαλήθευση", four_eyes=True),
                              Transition("open", EDIT, "Επανάνοιγμα"))},
        final=("verified",),
    )


__all__ = ["AUTHORIZE_INVESTIGATION", "CLASSIFICATION", "RISK", "YES_NO_TBD", "document_workflow", "notes",
           "owner", "register_workflow", "review_date", "title", "verified_workflow"]
