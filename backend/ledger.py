"""Tamper-evident audit ledger (database/migrations/0003_audit_ledger.sql).

One append-only chain for every accountable action: account changes, security-policy changes, incident
handling. Each entry carries the SHA-256 of the previous entry, so editing or deleting any entry breaks
the chain (verify() finds the first broken entry). Checkpoints (every CHECKPOINT_EVERY entries, or on
demand) record the head hash, optionally signed with Ed25519 (LEDGER_SIGNING_KEY) and copied to the
security log / SIEM, so even a cut-off tail or a rewritten chain is exposed by a copy kept elsewhere.

The entry is written in the SAME transaction as the change it records (record(conn, ...)): a change is
never committed without its ledger entry. The API's database role may insert here but never update or
delete (database/app_role.sql).

Privacy: people are stored as keyed pseudonyms (HMAC-SHA256 with a key derived from DATA_ENCRYPTION_KEY),
never as e-mail addresses, and no free text is kept. Whoever knows an address can check its entries
(ref()); the ledger alone names nobody, and GDPR erasure needs no change to it.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from datetime import UTC, datetime

import crypto_box
import security_log

GENESIS = "0" * 64
LOCK_KEY = 72_616_402                       # pg_advisory_xact_lock: one writer extends the chain at a time
CHECKPOINT_EVERY = int(os.getenv("LEDGER_CHECKPOINT_EVERY", "100"))
KINDS = {"account", "policy", "incident", "audit"}


def ref(identity: str) -> str:
    """Keyed pseudonym of a person (e-mail) or the identity as is for non-personal ids."""
    identity = (identity or "").strip()
    if "@" not in identity:
        return identity[:140]
    digest = hmac.new(crypto_box.subkey("ledger-ref"), identity.lower().encode(), hashlib.sha256).hexdigest()
    return "p:" + digest[:32]


def entry_hash(prev_hash: str, at: datetime, kind: str, action: str, actor_ref: str, target_ref: str) -> str:
    body = json.dumps([at.astimezone(UTC).isoformat(timespec="microseconds"), kind, action, actor_ref, target_ref],
                      ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(f"{prev_hash}\n{body}".encode()).hexdigest()


def record(conn, kind: str, action: str, actor: str, target: str = "") -> dict:
    """Append one entry, inside the caller's transaction (conn)."""
    if kind not in KINDS:
        raise ValueError(f"unknown ledger kind {kind}")
    conn.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK_KEY,))
    last = conn.execute("SELECT seq, hash FROM audit_ledger ORDER BY seq DESC LIMIT 1").fetchone()
    prev = last["hash"] if last else GENESIS
    at = datetime.now(UTC)
    actor_ref, target_ref = ref(actor)[:40], ref(target)
    digest = entry_hash(prev, at, kind, action[:40], actor_ref, target_ref)
    row = conn.execute("""INSERT INTO audit_ledger (at, kind, action, actor_ref, target_ref, prev_hash, hash)
                          VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING seq, hash""",
                       (at, kind, action[:40], actor_ref, target_ref, prev, digest)).fetchone()
    if row["seq"] % CHECKPOINT_EVERY == 0:
        checkpoint(conn, row["seq"], row["hash"])
    return row


def _signing_key():
    raw = os.getenv("LEDGER_SIGNING_KEY", "").strip()
    if not raw:
        return None
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(base64.b64decode(raw))


def public_key() -> str | None:
    """Base64 Ed25519 public key of LEDGER_SIGNING_KEY (give it to auditors), or None."""
    key = _signing_key()
    if key is None:
        return None
    from cryptography.hazmat.primitives import serialization
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def checkpoint(conn, seq: int | None = None, head: str | None = None) -> dict | None:
    """Record the head of the chain (signed when LEDGER_SIGNING_KEY is set) and copy it to the SIEM."""
    if seq is None:
        last = conn.execute("SELECT seq, hash FROM audit_ledger ORDER BY seq DESC LIMIT 1").fetchone()
        if last is None:
            return None
        seq, head = last["seq"], last["hash"]
    key = _signing_key()
    signature = base64.b64encode(key.sign(f"{seq}:{head}".encode())).decode() if key else None
    conn.execute("""INSERT INTO audit_checkpoints (seq, hash, signature) VALUES (%s, %s, %s)
                    ON CONFLICT (seq) DO NOTHING""", (seq, head, signature))
    security_log.event("audit_checkpoint", seq=seq, hash=head, signed=bool(signature))
    return {"seq": seq, "hash": head, "signature": signature}


def verify(conn, batch: int = 5000) -> dict:
    """Recompute the whole chain and check every checkpoint (and its signature, when a key is set).
    {"ok", "entries", "head", "first_bad_seq", "problem"}"""
    prev, count, last_seq = GENESIS, 0, 0
    hashes: dict[int, str] = {}
    while True:
        rows = conn.execute("""SELECT seq, at, kind, action, actor_ref, target_ref, prev_hash, hash FROM audit_ledger
                               WHERE seq > %s ORDER BY seq LIMIT %s""", (last_seq, batch)).fetchall()
        if not rows:
            break
        for r in rows:
            if r["prev_hash"] != prev:
                return _bad(count, prev, r["seq"], "an entry before this one was changed or removed")
            if entry_hash(prev, r["at"], r["kind"], r["action"], r["actor_ref"], r["target_ref"]) != r["hash"]:
                return _bad(count, prev, r["seq"], "this entry was changed")
            prev, last_seq, count = r["hash"], r["seq"], count + 1
            hashes[r["seq"]] = r["hash"]
    key = _signing_key()
    for cp in conn.execute("SELECT seq, hash, signature FROM audit_checkpoints ORDER BY seq").fetchall():
        if hashes.get(cp["seq"]) != cp["hash"]:
            return _bad(count, prev, cp["seq"], "the chain no longer matches a checkpoint (entries rewritten or cut off)")
        if key is not None:
            from cryptography.exceptions import InvalidSignature
            try:
                key.public_key().verify(base64.b64decode(cp["signature"] or ""), f"{cp['seq']}:{cp['hash']}".encode())
            except (InvalidSignature, ValueError):
                return _bad(count, prev, cp["seq"], "a checkpoint signature is invalid")
    return {"ok": True, "entries": count, "head": prev, "first_bad_seq": None, "problem": None}


def _bad(count: int, head: str, seq: int, problem: str) -> dict:
    security_log.event("audit_ledger_broken", seq=seq, problem=problem)
    return {"ok": False, "entries": count, "head": head, "first_bad_seq": seq, "problem": problem}


def main() -> int:                                   # python -m ledger verify | checkpoint
    import sys

    from database import get_connection
    command = sys.argv[1] if len(sys.argv) > 1 else "verify"
    with get_connection() as conn:
        out = verify(conn) if command == "verify" else checkpoint(conn)
    print(json.dumps(out, ensure_ascii=False, default=str))
    return 0 if (out or {}).get("ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
