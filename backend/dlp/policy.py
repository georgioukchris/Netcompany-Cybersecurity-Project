from typing import Any

import hashlib
import json

from dlp.datatypes import BY_KEY, POLICY_ROWS, STRICTNESS, TYPES

# Everything below is derived from the type catalogue (datatypes.py): one declaration per type.
# Human-readable (Greek) labels for the block reason shown to the user.
CATEGORY_LABELS: dict[str, str] = {t.key: t.label for t in TYPES}
CRITICAL_TYPES: set[str] = {t.key for t in TYPES if t.critical}

# ---------------------------------------------------------------------------
# DLP policy matrix - "Πίνακας αντιστοίχισης κατηγοριών δεδομένων και ενεργειών"
#
#   BLOCK        not sent at all
#   WARN         the user must confirm; then sent as it is
#   WARN_REDACT  the user must confirm; then the values are sent as reversible pseudonyms
#   REDACT       sent as reversible pseudonyms ([AFM_001]); real values restored locally
#   ALLOW        sent as it is (still counted in the dashboard)
# ---------------------------------------------------------------------------
POLICY_RULES: dict[str, str] = {t.key: t.action for t in TYPES}
ACTION_RANK = {"ALLOW": 0, "REDACT": 1, "WARN": 2, "BLOCK": 3}
REDACT_RULES = {"REDACT", "WARN_REDACT"}
WARN_RULES = {"WARN", "WARN_REDACT"}
_STRICTNESS = STRICTNESS


def build_table(rules: dict[str, str]) -> list[dict[str, Any]]:
    """The policy table (rows of the catalogue) for a set of rules; a row shows its strictest action."""
    table = []
    for row in POLICY_ROWS:
        types = [t.key for t in TYPES if t.row == row.key]
        action = max((rules.get(t, BY_KEY[t].action) for t in types), key=_STRICTNESS.__getitem__)
        table.append({"category": row.title, "types": types, "action": action, "why": row.why})
    return table


# Table rows, for the dashboard's policy panel (type groups shown per row).
POLICY_TABLE = build_table(POLICY_RULES)


def policy_fingerprint(rules: dict[str, str]) -> str:
    """Short content hash of a rule set: changes exactly when a rule changes (the extension and the
    incidents record it, so "which policy decided this?" always has an answer)."""
    canon = json.dumps(sorted(rules.items()), separators=(",", ":"))
    return hashlib.sha256(canon.encode()).hexdigest()[:16]


POLICY_VERSION = policy_fingerprint(POLICY_RULES)


def policy_rows(rules: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """The DLP matrix in force (category -> types -> action), with readable type labels.
    One builder for the Admin Console, the User Dashboard and the extension's settings page."""
    table = POLICY_TABLE if rules is None else build_table(rules)
    return [{**row, "type_labels": [CATEGORY_LABELS.get(t, t) for t in row["types"]]} for row in table]


def rule_for(finding_type: str, rules: dict[str, str] | None = None) -> str:
    # Unknown future detector types are handled safely (warned), never silently allowed.
    return (POLICY_RULES if rules is None else rules).get(finding_type, "WARN")


def redact_types(findings: list[dict[str, Any]], rules: dict[str, str] | None = None) -> set[str]:
    """Finding types whose values must be replaced by pseudonyms before sending."""
    return {f["type"] for f in findings if rule_for(f["type"], rules) in REDACT_RULES}


def _labels(types: list[str]) -> str:
    return ", ".join(CATEGORY_LABELS.get(t, t) for t in types)


def evaluate_policy(findings: list[dict[str, Any]], rules: dict[str, str] | None = None) -> dict[str, Any]:
    """Apply the DLP matrix (the catalogue defaults, or the given rules of a policy version).
    The strictest action wins: BLOCK > WARN > REDACT > ALLOW."""
    types = [t for t in list(CATEGORY_LABELS) if t in {f["type"] for f in findings}]
    types += sorted({f["type"] for f in findings} - set(types))
    block = [t for t in types if rule_for(t, rules) == "BLOCK"]
    warn = [t for t in types if rule_for(t, rules) in WARN_RULES]
    redact = [t for t in types if rule_for(t, rules) in REDACT_RULES]
    allow = [t for t in types if rule_for(t, rules) == "ALLOW"]
    action = "BLOCK" if block else "WARN" if warn else "REDACT" if redact else "ALLOW"
    found = set(types)

    if action == "BLOCK":
        reason = f"Η αποστολή μπλοκαρίστηκε: {_labels(block)}. Αφαίρεσέ τα από το μήνυμα και ξαναστείλε."
        risk = "CRITICAL"
    elif action == "WARN":
        reason = f"Περιέχει {_labels(warn)}. Χρειάζεται επιβεβαίωση πριν από την αποστολή."
        if redact:
            reason += f" Θα σταλούν ως ψευδώνυμα: {_labels(redact)}."
        risk = "CRITICAL" if found & CRITICAL_TYPES else "HIGH"
        if set(warn) <= {"PROMPT_INJECTION", "SOURCE_CODE"} and not redact:
            risk = "MEDIUM"
    elif action == "REDACT":
        reason = f"Στάλθηκαν ως αναστρέψιμα ψευδώνυμα: {_labels(redact)}."
        risk = "HIGH"
    else:
        reason = (f"Επιτρέπεται: {_labels(allow)} (βασικά δεδομένα χαμηλού κινδύνου)." if allow
                  else "Δεν εντοπίστηκαν γνωστά ευαίσθητα μοτίβα.")
        risk = "LOW"

    return {
        "action": action, "reason": reason, "risk": risk,
        "rules": [{"type": t, "action": rule_for(t, rules)} for t in types],
        "block_types": block, "warn_types": warn, "redact_types": redact, "allow_types": allow,
    }
