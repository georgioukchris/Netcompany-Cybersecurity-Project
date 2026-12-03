"""Applicability, requirement status rules, gap analysis and summaries. Pure functions (no database):
the store passes rows in, the API turns errors into HTTP answers.

The rules that keep the dashboard honest:
  * a status is set by a person with the right permission, never computed into IMPLEMENTED / VERIFIED;
  * VERIFIED needs at least one verified, unexpired evidence item for the requirement, verified by someone
    other than its author, and the person setting VERIFIED must hold VERIFY;
  * NOT_APPLICABLE needs a written justification and LEGAL_DECIDE;
  * EXPIRED and REQUIRES_REVIEW are derived (evidence expired / the legal requirement changed since the
    status was set) and cannot be set by hand;
  * a framework is only "applicable" or "not applicable" after a person approved the decision.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any

from compliance import conditions
from compliance.model import (DERIVED_STATUSES, EDIT, EXPIRED, GAP_IDENTIFIED, IMPLEMENTED, IN_PROGRESS,
                              LEGAL_DECIDE, NOT_APPLICABLE, NOT_ASSESSED, REQUIRES_REVIEW, SETTABLE_STATUSES,
                              VERIFIED, VERIFY)
from compliance.registry import Registry


class RuleError(ValueError):
    """A request that breaks a compliance rule (HTTP 409 / 403 in the API)."""

    def __init__(self, message: str, forbidden: bool = False):
        super().__init__(message)
        self.forbidden = forbidden


# ------------------------------------------------------------------------------------------ applicability
@dataclass(frozen=True)
class Applicability:
    framework: str
    result: bool | None                  # engine proposal: True / False / None (not enough answers)
    reasons: tuple[str, ...]
    missing_facts: tuple[str, ...]


def propose_applicability(reg: Registry, facts: dict[str, Any]) -> dict[str, Applicability]:
    labels = reg.fact_labels()
    out = {}
    for fw in reg.frameworks.values():
        result, reasons = conditions.evaluate(fw.applicability, facts, labels)
        for dep in fw.depends_on:
            dep_result, _ = conditions.evaluate(reg.frameworks[dep].applicability, facts, labels)
            if dep_result is False:
                result, reasons = False, [*reasons, f"Προϋποθέτει {reg.frameworks[dep].short}, που δεν εφαρμόζεται"]
        missing = tuple(sorted(f for f in conditions.facts_used(fw.applicability) if facts.get(f) in (None, "")))
        out[fw.id] = Applicability(fw.id, result, tuple(reasons), missing)
    return out


def requirement_applies(req: dict[str, Any], facts: dict[str, Any], labels: dict[str, str]) -> tuple[bool | None, list[str]]:
    if "applies_if" not in req:
        return True, []
    return conditions.evaluate(req["applies_if"], facts, labels)


# ----------------------------------------------------------------------------------------- status rules
def check_status_change(new_status: str, *, permissions: frozenset[str], note: str,
                        verified_evidence: list[dict[str, Any]], actor_id: int) -> None:
    """Raises RuleError when the change is not allowed. `verified_evidence`: the requirement's evidence rows
    with verification == 'verified' (each with author_id, reviewer_id, expires_at)."""
    if new_status in DERIVED_STATUSES:
        raise RuleError(f"Η κατάσταση {new_status} προκύπτει αυτόματα και δεν ορίζεται με το χέρι.")
    if new_status not in SETTABLE_STATUSES:
        raise RuleError(f"Άγνωστη κατάσταση {new_status}.")
    if new_status == VERIFIED:
        if VERIFY not in permissions:
            raise RuleError("Η κατάσταση VERIFIED απαιτεί ρόλο ελέγχου (verify).", forbidden=True)
        valid = [e for e in verified_evidence if not is_expired(e.get("expires_at"))]
        if not valid:
            raise RuleError("Η κατάσταση VERIFIED απαιτεί τουλάχιστον ένα επαληθευμένο, μη ληγμένο τεκμήριο.")
        if all(e.get("author_id") == actor_id for e in valid):
            raise RuleError("Δεν μπορείς να επαληθεύσεις απαίτηση μόνο με δικά σου τεκμήρια (αρχή των τεσσάρων ματιών).",
                            forbidden=True)
        return
    if new_status == NOT_APPLICABLE:
        if LEGAL_DECIDE not in permissions:
            raise RuleError("Το NOT_APPLICABLE είναι νομική απόφαση (legal_decide).", forbidden=True)
        if len((note or "").strip()) < 20:
            raise RuleError("Το NOT_APPLICABLE χρειάζεται γραπτή αιτιολόγηση (τουλάχιστον 20 χαρακτήρες).")
        return
    if EDIT not in permissions:
        raise RuleError("Δεν έχεις δικαίωμα αλλαγής κατάστασης.", forbidden=True)


def check_evidence_verification(*, evidence: dict[str, Any], actor_id: int, permissions: frozenset[str]) -> None:
    if VERIFY not in permissions:
        raise RuleError("Η επαλήθευση τεκμηρίου απαιτεί ρόλο ελέγχου (verify).", forbidden=True)
    if evidence.get("author_id") == actor_id:
        raise RuleError("Δεν μπορείς να επαληθεύσεις δικό σου τεκμήριο (αρχή των τεσσάρων ματιών).", forbidden=True)


def is_expired(expires_at: Any, now: datetime | None = None) -> bool:
    if not expires_at:
        return False
    now = now or datetime.now(UTC)
    if isinstance(expires_at, datetime):
        return expires_at <= now
    if isinstance(expires_at, date):
        return expires_at <= now.date()
    return datetime.fromisoformat(str(expires_at)).date() <= now.date()


def effective_status(stored: dict[str, Any] | None, req: dict[str, Any], verified_evidence: list[dict[str, Any]],
                     now: datetime | None = None) -> str:
    """The status shown: the stored one, unless it became EXPIRED or REQUIRES_REVIEW."""
    if not stored:
        return NOT_ASSESSED
    status = stored["status"]
    if stored.get("requirement_version") is not None and int(stored["requirement_version"]) != int(req.get("version", 1)) \
            and status not in (NOT_ASSESSED,):
        return REQUIRES_REVIEW
    if status == VERIFIED and not any(not is_expired(e.get("expires_at"), now) for e in verified_evidence):
        return EXPIRED
    return status


# ------------------------------------------------------------------------------------------ gap analysis
GAP_STATUSES = (NOT_ASSESSED, GAP_IDENTIFIED, IN_PROGRESS, EXPIRED, REQUIRES_REVIEW)
RISK_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def gap_analysis(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """rows: requirement views (id, framework, status, risk, due_date, applies). Gaps first by risk, then due."""
    gaps = [r for r in rows if r.get("applies") is not False and r["status"] in GAP_STATUSES]
    return sorted(gaps, key=lambda r: (RISK_ORDER.get(r.get("risk") or "MEDIUM", 2), str(r.get("due_date") or "9999"), r["id"]))


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    by_status: dict[str, int] = {}
    for r in rows:
        by_status[r["status"]] = by_status.get(r["status"], 0) + 1
    applicable = [r for r in rows if r["status"] != NOT_APPLICABLE and r.get("applies") is not False]
    done = sum(1 for r in applicable if r["status"] in (IMPLEMENTED, VERIFIED))
    return {"total": len(rows), "by_status": by_status, "applicable": len(applicable),
            "implemented_or_verified": done, "verified": by_status.get(VERIFIED, 0),
            "gaps": len(gap_analysis(rows)),
            # A progress figure, never a compliance verdict.
            "progress_pct": round(100 * done / len(applicable)) if applicable else 0}
