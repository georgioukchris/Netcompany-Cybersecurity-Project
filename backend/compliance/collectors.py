"""Automatic technical evidence, collected from NexGuard's own components (no duplicated logic: every
collector calls the module that implements the control). A collected snapshot becomes an evidence version
with verification "unverified": a person still has to review it. Snapshots hold configuration facts and
counts only, never prompts, files, e-mail addresses or other personal data.

A new collector = one function + one line in COLLECTORS; a control refers to it by name (controls.json).
"""
from __future__ import annotations

import os
import platform
from collections.abc import Callable
from datetime import UTC, datetime
from importlib import metadata
from typing import Any

import version


def _dlp_policy() -> dict[str, Any]:
    from dlp import policy_versions
    rules, version_label = policy_versions.effective(None)
    counts: dict[str, int] = {}
    for action in rules.values():
        counts[action] = counts.get(action, 0) + 1
    return {"policy_version": version_label, "rules_by_action": counts, "fail_closed": True,
            "note": "Το extension και το API δεν στέλνουν δεδομένα χωρίς επιτυχή έλεγχο (NO SCAN — NO SEND)."}


def _pseudonymization() -> dict[str, Any]:
    from dlp import policy_versions
    rules, version_label = policy_versions.effective(None)
    return {"policy_version": version_label,
            "types_pseudonymized": sorted(t for t, a in rules.items() if a in ("REDACT", "WARN_REDACT")),
            "scope": "Ανά αίτημα· οι πραγματικές τιμές δεν φεύγουν προς τον πάροχο AI όταν η πολιτική ορίζει REDACT."}


def _admin_mfa() -> dict[str, Any]:
    from identity import mfa
    return {"admin_mfa_required": mfa.admin_mfa_required()}


def _ledger() -> dict[str, Any]:
    from observability import ledger
    from core.database import get_connection
    with get_connection() as conn:
        result = ledger.verify(conn)
    return {k: result.get(k) for k in ("ok", "entries", "head", "first_bad_seq", "problem", "unsigned_checkpoints")}


def _retention() -> dict[str, Any]:
    from core import retention
    return {"data_retention_days": retention.retention_days(), "tables": [t for t, _ in retention.PURGES]}


def _encryption() -> dict[str, Any]:
    return {"algorithm": "AES-256-GCM", "key_configured": bool(os.getenv("DATA_ENCRYPTION_KEY")),
            "key_rotation_pending": bool(os.getenv("DATA_ENCRYPTION_KEY_OLD"))}


def _signing() -> dict[str, Any]:
    from identity import signing
    return {"enabled": signing.enabled(), "public_key": signing.public_key()}


def _incidents() -> dict[str, Any]:
    from core import database
    stats = database.incident_stats()
    return {k: v for k, v in stats.items() if isinstance(v, int | float)}       # counts only


def _sbom() -> dict[str, Any]:
    """CycloneDX-style list of the Python packages installed in the running backend."""
    comps = sorted({(d.metadata["Name"], d.version) for d in metadata.distributions() if d.metadata["Name"]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.5",
            "metadata": {"component": {"type": "application", "name": "nexguard-backend", "version": version.__version__},
                         "tools": ["nexguard compliance collector"], "python": platform.python_version()},
            "components": [{"type": "library", "name": n, "version": v, "purl": f"pkg:pypi/{n.lower()}@{v}"} for n, v in comps]}


COLLECTORS: dict[str, Callable[[], dict[str, Any]]] = {
    "dlp_policy": _dlp_policy, "pseudonymization": _pseudonymization, "admin_mfa": _admin_mfa, "ledger": _ledger,
    "retention": _retention, "encryption": _encryption, "signing": _signing, "incidents": _incidents, "sbom": _sbom,
}
EVIDENCE_TYPE = {"ledger": "audit_log", "incidents": "audit_log", "sbom": "sbom"}


def collect(name: str) -> dict[str, Any]:
    if name not in COLLECTORS:
        raise KeyError(name)
    return {"collector": name, "collected_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "nexguard_version": version.__version__, "data": COLLECTORS[name]()}
