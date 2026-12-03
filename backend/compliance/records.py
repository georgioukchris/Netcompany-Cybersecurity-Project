"""Register records: validation against a RegisterSpec, encryption of personal fields, workflow moves and
deadlines. Pure (no database).

Personal fields (FieldSpec.personal) are stored encrypted with crypto_box (AES-GCM, key outside the
database, associated data = tenant + register + field, so a value cannot be moved to another record) and
returned only to users with the SENSITIVE permission; others see "•••".
"""
from __future__ import annotations

import re
from datetime import UTC, date, datetime, timedelta
from typing import Any

from core import crypto_box
from compliance.assessment import RuleError
from compliance.frameworks.gr_employee_privacy import PROHIBITED_PURPOSES
from compliance.model import SENSITIVE, RegisterSpec, Transition

_URL = re.compile(r"^https?://[^\s<>\"']{1,1990}$")
MASK = "•••"
ENC_PREFIX = "enc:"


def _aad(tenant_id: int, register: str, field: str) -> str:
    return f"compliance:{tenant_id}:{register}:{field}"


def validate(spec: RegisterSpec, data: dict[str, Any], *, partial: bool = False) -> dict[str, Any]:
    """Returns the cleaned data or raises RuleError. Unknown fields are rejected (no mass assignment)."""
    if not isinstance(data, dict):
        raise RuleError("Τα δεδομένα πρέπει να είναι αντικείμενο.")
    fields = {f.id: f for f in spec.fields}
    unknown = sorted(set(data) - set(fields))
    if unknown:
        raise RuleError(f"Άγνωστα πεδία: {', '.join(unknown)}")
    clean: dict[str, Any] = {}
    for fid, f in fields.items():
        if fid not in data:
            if f.required and not partial:
                raise RuleError(f"Το πεδίο «{f.label}» είναι υποχρεωτικό.")
            continue
        value = data[fid]
        if value is None or value == "":
            if f.required:
                raise RuleError(f"Το πεδίο «{f.label}» είναι υποχρεωτικό.")
            clean[fid] = None
            continue
        clean[fid] = _coerce(f, value)
    if spec.id == "gr_monitoring_purposes" and clean.get("category") in PROHIBITED_PURPOSES:
        raise RuleError("Ο σκοπός αυτός δεν υποστηρίζεται από το NexGuard (αξιολόγηση / προφίλ εργαζομένων).")
    return clean


def _text(f, value: Any) -> str:
    if not isinstance(value, str):
        raise RuleError(f"«{f.label}»: αναμένεται κείμενο.")
    limit = f.max_length if f.type == "text" else max(f.max_length, 8000)
    value = value.strip()
    if len(value) > limit:
        raise RuleError(f"«{f.label}»: έως {limit} χαρακτήρες.")
    return value


def _enum(f, value: Any) -> str:
    if value not in {k for k, _ in f.options}:
        if value in PROHIBITED_PURPOSES:
            raise RuleError("Ο σκοπός αυτός δεν υποστηρίζεται από το NexGuard (αξιολόγηση / προφίλ εργαζομένων).")
        raise RuleError(f"«{f.label}»: μη έγκυρη επιλογή.")
    return value


def _bool(f, value: Any) -> bool:
    if not isinstance(value, bool):
        raise RuleError(f"«{f.label}»: αναμένεται ναι / όχι.")
    return value


def _int(f, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 10**12):
        raise RuleError(f"«{f.label}»: αναμένεται μη αρνητικός ακέραιος.")
    return value


def _date(f, value: Any) -> str:
    try:
        return date.fromisoformat(str(value)).isoformat()
    except ValueError as exc:
        raise RuleError(f"«{f.label}»: ημερομηνία ΕΕΕΕ-ΜΜ-ΗΗ.") from exc


def _datetime(f, value: Any) -> str:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise RuleError(f"«{f.label}»: ημερομηνία και ώρα ISO 8601.") from exc
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).astimezone(UTC).isoformat()


def _url(f, value: Any) -> str:
    if not isinstance(value, str) or not _URL.match(value.strip()):
        raise RuleError(f"«{f.label}»: διεύθυνση http(s).")
    return value.strip()


COERCE = {"text": _text, "longtext": _text, "enum": _enum, "bool": _bool, "int": _int, "date": _date,
          "datetime": _datetime, "url": _url}


def _coerce(f, value: Any) -> Any:
    """One function per field type (COERCE): a new field type is one function + one entry."""
    if f.type not in COERCE:
        raise RuleError(f"«{f.label}»: άγνωστος τύπος πεδίου.")
    return COERCE[f.type](f, value)


def seal(spec: RegisterSpec, tenant_id: int, data: dict[str, Any]) -> dict[str, Any]:
    out = dict(data)
    for f in spec.fields:
        if f.personal and out.get(f.id) not in (None, ""):
            out[f.id] = ENC_PREFIX + crypto_box.encrypt(str(out[f.id]), _aad(tenant_id, spec.id, f.id))
    return out


def unseal(spec: RegisterSpec, tenant_id: int, data: dict[str, Any], permissions: frozenset[str]) -> dict[str, Any]:
    out = dict(data)
    for f in spec.fields:
        value = out.get(f.id)
        if f.personal and isinstance(value, str) and value.startswith(ENC_PREFIX):
            if SENSITIVE not in permissions:
                out[f.id] = MASK
            else:
                try:
                    out[f.id] = crypto_box.decrypt(value[len(ENC_PREFIX):], _aad(tenant_id, spec.id, f.id))
                except crypto_box.DecryptError:   # wrong key / moved value: never show ciphertext, never crash
                    out[f.id] = MASK
    return out


def can_read(spec: RegisterSpec, permissions: frozenset[str]) -> bool:
    return not spec.sensitive or SENSITIVE in permissions


def find_transition(spec: RegisterSpec, state: str, to: str) -> Transition:
    if spec.workflow is None:
        raise RuleError("Το μητρώο δεν έχει ροή εργασιών.")
    for t in spec.workflow.transitions.get(state, ()):
        if t.to == to:
            return t
    raise RuleError(f"Δεν επιτρέπεται η μετάβαση από «{spec.workflow.states.get(state, state)}» σε "
                    f"«{spec.workflow.states.get(to, to)}».")


def check_transition(spec: RegisterSpec, record: dict[str, Any], to: str, *, actor_id: int,
                     permissions: frozenset[str]) -> Transition:
    t = find_transition(spec, record["state"], to)
    if t.permission not in permissions:
        raise RuleError("Δεν έχεις δικαίωμα για αυτή τη μετάβαση.", forbidden=True)
    if t.four_eyes and record.get("created_by") == actor_id:
        raise RuleError("Αυτή η μετάβαση γίνεται από άλλο πρόσωπο από εκείνο που δημιούργησε την εγγραφή.",
                        forbidden=True)
    return t


def deadlines(spec: RegisterSpec, record: dict[str, Any], overrides: dict[str, int] | None = None,
              now: datetime | None = None) -> list[dict[str, Any]]:
    """Open deadlines of the record's current state (due time, hours left, overdue)."""
    if spec.workflow is None:
        return []
    now = now or datetime.now(UTC)
    overrides = overrides or {}
    out = []
    state = record["state"]
    for d in spec.workflow.deadlines:
        if state in d.met_by or state in spec.workflow.final or (d.applies_in and state not in d.applies_in):
            continue
        start = record.get("created_at") if d.start == "created_at" else (record.get("data") or {}).get(d.start)
        if not start:
            continue
        start_dt = start if isinstance(start, datetime) else datetime.fromisoformat(str(start).replace("Z", "+00:00"))
        if start_dt.tzinfo is None:
            start_dt = start_dt.replace(tzinfo=UTC)
        hours = int(overrides.get(d.key, d.hours))
        due = start_dt + timedelta(hours=hours)
        out.append({"key": d.key, "label": d.label, "source": d.source, "hours": hours,
                    "configured": d.key in overrides, "due_at": due.isoformat(),
                    "hours_left": round((due - now).total_seconds() / 3600, 1), "overdue": due < now})
    return out
