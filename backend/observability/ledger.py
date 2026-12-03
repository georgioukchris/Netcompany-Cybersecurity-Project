"""Tamper-evident audit ledger (database/migrations/0003_audit_ledger.sql).

One append-only chain for every accountable action: account changes, security-policy changes, incident
handling. Each entry carries the SHA-256 of the previous entry, so editing or deleting any entry breaks
the chain (verify() finds the first broken entry). Checkpoints (every CHECKPOINT_EVERY entries, or on
demand) record the head hash, optionally signed with Ed25519 (SIGNING_KEY) and copied to the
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

from core import crypto_box
from observability import security_log

GENESIS = "0" * 64
LOCK_KEY = 72_616_402                       # pg_advisory_xact_lock: one writer extends the chain at a time
CHECKPOINT_EVERY = int(os.getenv("LEDGER_CHECKPOINT_EVERY", "100"))
KINDS = {"account", "policy", "incident", "audit", "compliance"}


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
    from identity import signing                      # SIGNING_KEY (also signs the extension's policy and verdicts)
    return signing._key()


def public_key() -> str | None:
    """Base64 Ed25519 public key of SIGNING_KEY (give it to auditors), or None."""
    from identity import signing
    return signing.public_key()


def checkpoint(conn, seq: int | None = None, head: str | None = None) -> dict | None:
    """Record the head of the chain (signed when SIGNING_KEY is set) and copy it to the SIEM."""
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
    keys = trusted_keys()
    unsigned = 0
    for cp in conn.execute("SELECT seq, hash, signature FROM audit_checkpoints ORDER BY seq").fetchall():
        if hashes.get(cp["seq"]) != cp["hash"]:
            return _bad(count, prev, cp["seq"], "the chain no longer matches a checkpoint (entries rewritten or cut off)")
        if not cp["signature"]:
            unsigned += 1           # written while no SIGNING_KEY was set: hash checked, signature cannot be
            continue
        if keys and not any(_signed_by(k, cp) for k in keys):
            return _bad(count, prev, cp["seq"], "a checkpoint signature is invalid (or made with a key not trusted)")
    return {"ok": True, "entries": count, "head": prev, "first_bad_seq": None, "problem": None,
            "unsigned_checkpoints": unsigned}


def trusted_keys() -> list:
    """Public keys a checkpoint may be signed with: the current SIGNING_KEY and the retired ones listed in
    SIGNING_PUBLIC_KEYS_OLD (comma-separated base64 public keys), so rotating the key keeps old checkpoints
    verifiable without keeping old private keys."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    keys = []
    current = _signing_key()
    if current is not None:
        keys.append(current.public_key())
    for raw in os.getenv("SIGNING_PUBLIC_KEYS_OLD", "").split(","):
        if raw.strip():
            keys.append(Ed25519PublicKey.from_public_bytes(base64.b64decode(raw.strip())))
    return keys


def _signed_by(public, cp) -> bool:
    from cryptography.exceptions import InvalidSignature
    try:
        public.verify(base64.b64decode(cp["signature"]), f"{cp['seq']}:{cp['hash']}".encode())
        return True
    except (InvalidSignature, ValueError):
        return False


def _bad(count: int, head: str, seq: int, problem: str) -> dict:
    security_log.event("audit_ledger_broken", seq=seq, problem=problem)
    return {"ok": False, "entries": count, "head": head, "first_bad_seq": seq, "problem": problem,
            "unsigned_checkpoints": None}


def main() -> int:                                   # python -m ledger verify | checkpoint | pubkey
    import sys

    command = sys.argv[1] if len(sys.argv) > 1 else "verify"
    if command == "pubkey":
        print(public_key() or "")
        return 0 if public_key() else 1
    from core.database import get_connection
    with get_connection() as conn:
        out = verify(conn) if command == "verify" else checkpoint(conn)
    print(json.dumps(out, ensure_ascii=False, default=str))
    return 0 if (out or {}).get("ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
