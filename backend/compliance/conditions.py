"""Declarative applicability conditions, evaluated against the organisation profile (facts).

A condition is JSON, so catalogues and modules can state applicability without code:

    {"fact": "processes_personal_data", "eq": true}
    {"fact": "nis2_sector", "in": ["annex1", "annex2"]}
    {"fact": "employees", "gte": 50}
    {"all": [...]}  {"any": [...]}  {"not": {...}}
    true / false

evaluate() returns (result, reasons): every leaf explains itself in words, so a decision can be shown
and reviewed. An unanswered fact makes the leaf UNKNOWN (None); unknown never counts as "applies" or
"does not apply" by itself: the framework stays NOT_ASSESSED until a person answers or decides.
"""
from __future__ import annotations

from typing import Any

Result = bool | None
OPS = ("eq", "ne", "in", "gte", "lte", "truthy")


def _leaf(cond: dict[str, Any], facts: dict[str, Any], labels: dict[str, str]) -> tuple[Result, str]:
    fact = cond["fact"]
    name = labels.get(fact, fact)
    if fact not in facts or facts[fact] is None or facts[fact] == "":
        return None, f"«{name}»: δεν έχει απαντηθεί"
    value = facts[fact]
    op = next((o for o in OPS if o in cond), None)
    if op is None:
        raise ValueError(f"condition on {fact} has no operator")
    expected = cond[op]
    if op == "eq":
        ok = value == expected
    elif op == "ne":
        ok = value != expected
    elif op == "in":
        ok = value in expected
    elif op == "gte":
        ok = isinstance(value, int | float) and value >= expected
    elif op == "lte":
        ok = isinstance(value, int | float) and value <= expected
    else:
        ok = bool(value) is bool(expected)
    shown = {True: "ναι", False: "όχι"}.get(value, value) if isinstance(value, bool) else value
    return ok, f"«{name}» = {shown} → {'ισχύει' if ok else 'δεν ισχύει'}"


def evaluate(cond: Any, facts: dict[str, Any], labels: dict[str, str] | None = None) -> tuple[Result, list[str]]:
    labels = labels or {}
    if cond is True or cond is False:
        return cond, []
    if not isinstance(cond, dict):
        raise ValueError("a condition is an object or true/false")
    if "fact" in cond:
        result, why = _leaf(cond, facts, labels)
        return result, [why]
    if "not" in cond:
        result, why = evaluate(cond["not"], facts, labels)
        return (None if result is None else not result), [f"ΟΧΙ ({'; '.join(why)})"]
    for key in ("all", "any"):
        if key in cond:
            parts = [evaluate(c, facts, labels) for c in cond[key]]
            reasons = [r for _, rs in parts for r in rs]
            values = [v for v, _ in parts]
            if key == "all":
                if any(v is False for v in values):
                    return False, reasons
                return (None if any(v is None for v in values) else True), reasons
            if any(v is True for v in values):
                return True, reasons
            return (None if any(v is None for v in values) else False), reasons
    raise ValueError(f"unknown condition {sorted(cond)}")


def facts_used(cond: Any) -> set[str]:
    if not isinstance(cond, dict):
        return set()
    if "fact" in cond:
        return {cond["fact"]}
    out: set[str] = set()
    for key in ("all", "any"):
        for c in cond.get(key, ()):
            out |= facts_used(c)
    if "not" in cond:
        out |= facts_used(cond["not"])
    return out
