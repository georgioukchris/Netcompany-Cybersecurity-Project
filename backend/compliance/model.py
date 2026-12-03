"""Common vocabulary of the Regulatory Compliance Engine: statuses, roles, permissions and the
interfaces every regulatory module implements (Framework, FactSpec, RegisterSpec, Workflow).

Nothing here knows any specific law. A regulation is a module in compliance/frameworks/ that returns a
Framework built from these types, plus a versioned requirement catalogue in compliance/catalog/.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# ---------------------------------------------------------------------------------------------- statuses
NOT_ASSESSED = "NOT_ASSESSED"
NOT_APPLICABLE = "NOT_APPLICABLE"
GAP_IDENTIFIED = "GAP_IDENTIFIED"
IN_PROGRESS = "IN_PROGRESS"
IMPLEMENTED = "IMPLEMENTED"
VERIFIED = "VERIFIED"
EXPIRED = "EXPIRED"                  # derived: was VERIFIED, every verified evidence has expired
REQUIRES_REVIEW = "REQUIRES_REVIEW"  # derived: the legal requirement changed since the status was set

STATUSES = (NOT_ASSESSED, NOT_APPLICABLE, GAP_IDENTIFIED, IN_PROGRESS, IMPLEMENTED, VERIFIED, EXPIRED, REQUIRES_REVIEW)
SETTABLE_STATUSES = (NOT_ASSESSED, NOT_APPLICABLE, GAP_IDENTIFIED, IN_PROGRESS, IMPLEMENTED, VERIFIED)
DERIVED_STATUSES = (EXPIRED, REQUIRES_REVIEW)
RISK_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

# ----------------------------------------------------------------------------------------- roles / perms
COMPLIANCE_ADMIN = "compliance_admin"
DPO = "dpo"
SECURITY_OFFICER = "security_officer"
LEGAL_REVIEWER = "legal_reviewer"
INTERNAL_AUDITOR = "internal_auditor"
EXECUTIVE = "executive_readonly"
ROLES = (COMPLIANCE_ADMIN, DPO, SECURITY_OFFICER, LEGAL_REVIEWER, INTERNAL_AUDITOR, EXECUTIVE)

ROLE_LABELS = {
    COMPLIANCE_ADMIN: "Compliance Administrator", DPO: "Data Protection Officer (ΥΠΔ)",
    SECURITY_OFFICER: "Security Officer", LEGAL_REVIEWER: "Legal Reviewer",
    INTERNAL_AUDITOR: "Internal Auditor", EXECUTIVE: "Executive (read-only)",
}

# One permission = one kind of action. The backend checks these on every request (rbac.require).
VIEW = "view"                            # read registers, statuses, evidence metadata, reports
EDIT = "edit"                            # registers, requirement status up to IMPLEMENTED, remediation
EVIDENCE_ADD = "evidence_add"
VERIFY = "verify"                        # verify evidence / set VERIFIED (never on one's own evidence)
LEGAL_DECIDE = "legal_decide"            # applicability, NOT_APPLICABLE, legal basis, catalogue review
SENSITIVE = "sensitive"                  # data-subject requests, breaches, investigations (personal fields)
AUTHORIZE_INVESTIGATION = "authorize_investigation"
EXPORT = "export"
MEMBERS = "members"

PERMISSIONS: dict[str, frozenset[str]] = {
    COMPLIANCE_ADMIN: frozenset({VIEW, EDIT, EVIDENCE_ADD, VERIFY, LEGAL_DECIDE, EXPORT, MEMBERS}),
    DPO: frozenset({VIEW, EDIT, EVIDENCE_ADD, VERIFY, LEGAL_DECIDE, SENSITIVE, AUTHORIZE_INVESTIGATION, EXPORT}),
    SECURITY_OFFICER: frozenset({VIEW, EDIT, EVIDENCE_ADD, SENSITIVE, EXPORT}),
    LEGAL_REVIEWER: frozenset({VIEW, VERIFY, LEGAL_DECIDE, SENSITIVE, AUTHORIZE_INVESTIGATION, EXPORT}),
    INTERNAL_AUDITOR: frozenset({VIEW, EVIDENCE_ADD, VERIFY, EXPORT}),
    EXECUTIVE: frozenset({VIEW, EXPORT}),
}


def permissions_of(roles: set[str] | frozenset[str] | list[str]) -> frozenset[str]:
    out: set[str] = set()
    for role in roles:
        out |= PERMISSIONS.get(role, frozenset())
    return frozenset(out)


# ------------------------------------------------------------------------------------- module interfaces
@dataclass(frozen=True)
class FactSpec:
    """One question of the organisation profile (answered by people, never assumed)."""
    id: str
    label: str
    type: str = "bool"                    # bool | enum | int
    options: tuple[tuple[str, str], ...] = ()
    help: str = ""


@dataclass(frozen=True)
class FieldSpec:
    id: str
    label: str
    type: str = "text"                    # text | longtext | enum | date | datetime | bool | int | url
    required: bool = False
    options: tuple[tuple[str, str], ...] = ()
    personal: bool = False                # personal data: encrypted at rest, shown only with SENSITIVE
    max_length: int = 2000


@dataclass(frozen=True)
class Transition:
    to: str
    permission: str = EDIT
    label: str = ""
    four_eyes: bool = False               # the actor must differ from whoever created the record


@dataclass(frozen=True)
class Deadline:
    """A due time `hours` after `start` (record creation or a date/datetime field), open until the record
    reaches one of `met_by`. `applies_in`: only shown in these states (empty = every non-final state).
    Configurable per tenant (settings override `hours` by key); a working aid, never legal advice."""
    key: str
    met_by: tuple[str, ...]
    hours: int
    start: str = "created_at"
    label: str = ""
    source: str = ""                      # legal provision the default is taken from
    applies_in: tuple[str, ...] = ()


@dataclass(frozen=True)
class Workflow:
    initial: str
    states: dict[str, str]                # state -> label
    transitions: dict[str, tuple[Transition, ...]]
    final: tuple[str, ...] = ()
    deadlines: tuple[Deadline, ...] = ()


@dataclass(frozen=True)
class RegisterSpec:
    """A register (inventory, record of processing, risk register …) or a case type with a workflow."""
    id: str
    label: str
    fields: tuple[FieldSpec, ...]
    framework: str
    requirements: tuple[str, ...] = ()    # requirement ids this register provides evidence for
    workflow: Workflow | None = None
    sensitive: bool = False               # the whole register needs SENSITIVE to read
    retention_days: int | None = None     # default; tenant settings may change it
    title_field: str = "title"
    description: str = ""


@dataclass(frozen=True)
class Framework:
    id: str
    name: str
    short: str
    jurisdiction: str                     # EU | GR
    instrument: str                       # e.g. "Regulation (EU) 2016/679"
    official_source: str
    facts: tuple[FactSpec, ...]
    applicability: dict[str, Any]         # condition (compliance.conditions)
    applicability_note: str
    registers: tuple[RegisterSpec, ...] = ()
    optional: bool = False                # activated only when applicable and switched on (e.g. DORA)
    depends_on: tuple[str, ...] = ()      # e.g. GR employee privacy builds on GDPR
    sector: str = ""                      # empty = horizontal
    roles_note: str = ""                  # e.g. provider vs deployer, product provider vs customer
    timeline: tuple[tuple[str, str], ...] = field(default=())   # (ISO date, what applies)
