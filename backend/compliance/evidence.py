"""Tamper-evident evidence: every evidence item is a chain of immutable versions.

    content_hash = SHA-256(canonical JSON of the version body)
    chain_hash   = SHA-256(prev_chain_hash "\n" canonical JSON [tenant, evidence id, version, content_hash,
                                                              author, created_at])

The first version chains to GENESIS. Each new version is also anchored in the platform audit ledger
(ledger.record, kind "compliance"), whose own chain and signed checkpoints make a rewritten evidence
history visible even to someone who could rewrite this table. The API role cannot UPDATE or TRUNCATE
compliance_evidence_versions (database/app_role.sql); rows are only removed by the retention purge.

What is stored is a description, a link / reference and, optionally, the SHA-256 the author computed of the
original file: never the confidential document itself (data minimisation).
"""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

GENESIS = "0" * 64
EVIDENCE_TYPES = {
    "audit_log": "Αρχεία καταγραφής / ημερολόγιο ελέγχου", "security_test": "Αποτελέσματα δοκιμών ασφαλείας",
    "policy": "Πολιτική", "dpia": "ΕΑΠΔ", "dpa": "Σύμβαση επεξεργασίας (DPA)", "incident_report": "Έκθεση περιστατικού",
    "risk_assessment": "Εκτίμηση κινδύνων", "access_review": "Επανεξέταση πρόσβασης", "approval": "Έγκριση",
    "training": "Εκπαίδευση", "configuration": "Τεκμήριο ρύθμισης (αυτόματο)", "vulnerability_report": "Αναφορά ευπαθειών",
    "sbom": "SBOM", "other": "Άλλο",
}
# Default retention per type (days). A working default, configurable per tenant: not a legal retention period.
DEFAULT_RETENTION_DAYS = 6 * 365


def canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def content_hash(body: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(body).encode()).hexdigest()


def chain_hash(prev: str, *, tenant_id: int, evidence_id: int, version: int, body_hash: str, author_id: int | None,
               created_at: datetime) -> str:
    head = canonical([tenant_id, evidence_id, version, body_hash, author_id,
                      created_at.astimezone(UTC).isoformat(timespec="microseconds")])
    return hashlib.sha256(f"{prev}\n{head}".encode()).hexdigest()


def verify_chain(tenant_id: int, evidence_id: int, versions: list[dict[str, Any]]) -> dict[str, Any]:
    """versions ordered by version. Returns {"ok": bool, "count": n, "head": hash, "problem": str|None}."""
    prev = GENESIS
    for expected, v in enumerate(versions, start=1):
        if v["version"] != expected:
            return {"ok": False, "count": len(versions), "head": prev, "problem": f"λείπει η έκδοση {expected}"}
        if content_hash(v["body"]) != v["content_hash"]:
            return {"ok": False, "count": len(versions), "head": prev, "problem": f"αλλοιωμένο περιεχόμενο στην έκδοση {expected}"}
        if v["prev_hash"] != prev:
            return {"ok": False, "count": len(versions), "head": prev, "problem": f"σπασμένη αλυσίδα στην έκδοση {expected}"}
        recomputed = chain_hash(prev, tenant_id=tenant_id, evidence_id=evidence_id, version=v["version"],
                                body_hash=v["content_hash"], author_id=v.get("created_by"), created_at=v["created_at"])
        if recomputed != v["chain_hash"]:
            return {"ok": False, "count": len(versions), "head": prev, "problem": f"λάθος hash αλυσίδας στην έκδοση {expected}"}
        prev = v["chain_hash"]
    return {"ok": True, "count": len(versions), "head": prev, "problem": None}


def clean_body(body: dict[str, Any]) -> dict[str, Any]:
    """Allowed keys only, bounded sizes. `file_sha256` lets an auditor check the original kept elsewhere."""
    if not isinstance(body, dict):
        raise ValueError("body")
    out: dict[str, Any] = {}
    text = body.get("summary")
    if not isinstance(text, str) or not text.strip() or len(text) > 8000:
        raise ValueError("Περίληψη τεκμηρίου 1–8000 χαρακτήρες.")
    out["summary"] = text.strip()
    ref = body.get("reference")
    if ref not in (None, ""):
        if not isinstance(ref, str) or len(ref) > 500 or any(c in ref for c in "<>\"'"):
            raise ValueError("Μη έγκυρη αναφορά / σύνδεσμος.")
        out["reference"] = ref.strip()
    digest = body.get("file_sha256")
    if digest not in (None, ""):
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest.lower()):
            raise ValueError("file_sha256: 64 δεκαεξαδικοί χαρακτήρες.")
        out["file_sha256"] = digest.lower()
    snapshot = body.get("snapshot")
    if snapshot is not None:
        if len(canonical(snapshot)) > 200_000:
            raise ValueError("Το αυτόματο στιγμιότυπο είναι πολύ μεγάλο.")
        out["snapshot"] = snapshot
    return out
