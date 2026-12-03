"""Honeytokens: decoy values planted in confidential documents.

An admin creates a honeytoken for a document ("Συμβόλαιο Alpha v3"). NexGuard generates a
realistic but fake value (ΑΦΜ, IBAN, card number, email or API key) that passes the scanner's
own validators, shows it ONCE, and stores only a keyed digest (HMAC-SHA256) and a short hint.
The admin pastes the value into the document. If anyone later sends text containing it to an
AI service, the scan finds it, the prompt is blocked as PROTECTED_DOCUMENT and the hit names
the document: certain proof of which document leaked, with no false positives.

The user sees only "δεδομένα από προστατευμένο εταιρικό έγγραφο", never the word honeytoken.
Matching runs only where an incident is recorded (policy_check), so probing values always
leaves a trace; the policy preview does not check honeytokens.

Extend: add a type to GENERATORS (+ its canonical form in CANONICAL) and to the CHECK list
of honeytokens.token_type in the schema (database/migrations).
"""
import hashlib
import hmac
import logging
import re
import secrets
import string
import threading
import time
from collections.abc import Callable

from core.database import get_connection, one
from dlp.scanner import scan_prompt
from dlp.validators import afm_ok, iban_ok, luhn_ok

logger = logging.getLogger("ai_shield")

FINDING_TYPE = "PROTECTED_DOCUMENT"
CACHE_SECONDS = 30
_rng = secrets.SystemRandom()


# ------------------------------------------------------------------ generators
def _digits(n: int) -> str:
    return "".join(_rng.choice(string.digits) for _ in range(n))


def _afm() -> str:
    while True:
        body = str(_rng.randint(1, 9)) + _digits(7)
        check = (sum(int(body[i]) * 2 ** (8 - i) for i in range(8)) % 11) % 10
        value = body + str(check)
        if afm_ok(value):
            return value


def _iban() -> str:
    bban = "0" + _digits(6) + _digits(16)          # bank + branch (7) + account (16), Greek layout
    check = 98 - int("".join(str(int(c, 36)) for c in bban + "GR00")) % 97
    value = f"GR{check:02d}{bban}"
    if not iban_ok(value):        # never hand out a decoy that the scanner would not recognise
        raise RuntimeError("generated decoy IBAN failed its own check")
    return " ".join(value[i:i + 4] for i in range(0, len(value), 4))


def _card() -> str:
    while True:
        body = "4" + _digits(14)
        for d in string.digits:
            if luhn_ok(body + d):
                value = body + d
                return " ".join(value[i:i + 4] for i in range(0, 16, 4))


FIRST = ["nikos", "maria", "giorgos", "eleni", "kostas", "dimitra", "yannis", "sofia", "petros", "anna"]
LAST = ["papadopoulos", "georgiou", "nikolaou", "dimitriou", "konstantinou", "ioannou", "vlachos", "markou"]


def _email(domain: str) -> str:
    return f"{_rng.choice(FIRST)}.{_rng.choice(LAST)}{_rng.randint(10, 99)}@{domain}"


def _api_key() -> str:
    alphabet = string.ascii_letters + string.digits
    return "sk-live-" + "".join(_rng.choice(alphabet) for _ in range(40))


EMAIL_DOMAIN = "corp-mail.example"
GENERATORS: dict[str, Callable[[], str]] = {
    "AFM": _afm,
    "IBAN": _iban,
    "CREDIT_CARD": _card,
    "EMAIL": lambda: _email(EMAIL_DOMAIN),
    "API_SECRET": _api_key,
}
TYPES = tuple(GENERATORS)

# Canonical form used for the digest: what stays the same however the value is written
# (spaces, dashes, case). The scanner's entity span is canonicalised the same way.
CANONICAL: dict[str, Callable[[str], str]] = {
    "AFM": lambda s: re.sub(r"\D", "", s),
    "CREDIT_CARD": lambda s: re.sub(r"\D", "", s),
    "IBAN": lambda s: re.sub(r"[^A-Za-z0-9]", "", s).upper(),
    "EMAIL": lambda s: re.sub(r"\s", "", s).lower(),
    "API_SECRET": lambda s: re.sub(r"\s", "", s),
}


def generate(token_type: str) -> str:
    """A fresh decoy value that the scanner recognises as `token_type`."""
    if token_type not in GENERATORS:
        raise ValueError(f"unsupported honeytoken type {token_type}")
    for _ in range(20):
        value = GENERATORS[token_type]()
        if any(e["type"] == token_type for e in scan_prompt(f"value: {value}")["entities"]):
            return value
    raise RuntimeError(f"could not generate a detectable {token_type}")


def hint(token_type: str, value: str) -> str:
    """Last characters only, enough for an admin to tell decoys apart."""
    canon = CANONICAL[token_type](value)
    if token_type == "EMAIL":  # noqa: S105 - a token type name, not a secret
        local, _, domain = canon.partition("@")
        return f"{local[:2]}…@{domain}"
    return f"…{canon[-4:]}"


# ------------------------------------------------------------------ digest key
_key_lock = threading.Lock()
_key: bytes | None = None


def _digest_key() -> bytes:
    """Random key kept in the database (created once): digests cannot be recomputed from
    a list of candidate values without it."""
    global _key  # noqa: PLW0603 - key loaded once, lazily
    if _key is None:
        with _key_lock:
            if _key is None:
                with get_connection() as conn:
                    conn.execute("INSERT INTO app_secrets (name, value) VALUES ('honeytoken_key', %s) "
                                 "ON CONFLICT (name) DO NOTHING", (secrets.token_hex(32),))
                    row = one(conn.execute("SELECT value FROM app_secrets WHERE name = 'honeytoken_key'"))
                _key = bytes.fromhex(row["value"])
    return _key


def digest(token_type: str, value: str) -> str:
    canon = CANONICAL[token_type](value)
    return hmac.new(_digest_key(), f"{token_type}:{canon}".encode(), hashlib.sha256).hexdigest()


# ------------------------------------------------------------------ active set (cached)
_cache_lock = threading.Lock()
_cache: dict = {"at": 0.0, "digests": {}}


def invalidate_cache() -> None:
    with _cache_lock:
        _cache["at"] = 0.0


def _active() -> dict[str, int]:
    """digest -> honeytoken id of every non-revoked honeytoken (refreshed every CACHE_SECONDS)."""
    with _cache_lock:
        if time.monotonic() - _cache["at"] < CACHE_SECONDS:
            return _cache["digests"]
    with get_connection() as conn:
        rows = conn.execute("SELECT id, value_digest FROM honeytokens WHERE revoked_at IS NULL").fetchall()
    with _cache_lock:
        _cache["digests"] = {r["value_digest"]: r["id"] for r in rows}
        _cache["at"] = time.monotonic()
        return _cache["digests"]


def find(text: str, entities: list[dict]) -> list[int]:
    """Ids of the honeytokens present in `text`, using the scanner's entity spans (which
    already see through spacing, look-alike characters and other evasions)."""
    active = _active()
    if not active:
        return []
    hits = []
    for e in entities:
        if e["type"] in CANONICAL:
            token_id = active.get(digest(e["type"], text[e["start"]:e["end"]]))
            if token_id is not None and token_id not in hits:
                hits.append(token_id)
    return hits


# ------------------------------------------------------------------ admin + audit
COLS = "id, token_type, label, value_hint, created_by, created_at, revoked_at"


def create(token_type: str, label: str, created_by: str) -> tuple[dict, str]:
    """Returns (row, value). The value is shown once and never stored."""
    value = generate(token_type)
    with get_connection() as conn:
        row = one(conn.execute(
            f"INSERT INTO honeytokens (token_type, label, value_digest, value_hint, created_by) "  # noqa: S608  # nosec B608 - constant columns
            f"VALUES (%s, %s, %s, %s, %s) RETURNING {COLS}",
            (token_type, label, digest(token_type, value), hint(token_type, value), created_by)))
    invalidate_cache()
    return row, value


def revoke(token_id: int) -> dict | None:
    with get_connection() as conn:
        row = conn.execute(
            f"UPDATE honeytokens SET revoked_at = NOW() WHERE id = %s AND revoked_at IS NULL RETURNING {COLS}",  # noqa: S608  # nosec B608 - constant columns
            (token_id,)).fetchone()
    invalidate_cache()
    return row


def list_tokens() -> list[dict]:
    with get_connection() as conn:
        return conn.execute(
            """SELECT h.id, h.token_type, h.label, h.value_hint, h.created_by, h.created_at, h.revoked_at,
                      COUNT(x.id)::int AS hits, MAX(x.observed_at) AS last_hit_at
                 FROM honeytokens h LEFT JOIN honeytoken_hits x ON x.honeytoken_id = h.id
                GROUP BY h.id ORDER BY (COUNT(x.id) > 0) DESC, MAX(x.observed_at) DESC NULLS LAST, h.created_at DESC""").fetchall()


def recent_hits(limit: int = 50) -> list[dict]:
    with get_connection() as conn:
        return conn.execute(
            """SELECT x.id, x.honeytoken_id, h.label, h.token_type, x.incident_id, x.provider, x.source, x.observed_at
                 FROM honeytoken_hits x JOIN honeytokens h ON h.id = x.honeytoken_id
                ORDER BY x.observed_at DESC LIMIT %s""", (limit,)).fetchall()


def hits_for_incident(incident_id: int) -> list[dict]:
    with get_connection() as conn:
        return conn.execute(
            """SELECT h.id, h.label, h.token_type, h.value_hint FROM honeytoken_hits x
                 JOIN honeytokens h ON h.id = x.honeytoken_id WHERE x.incident_id = %s ORDER BY h.label""",
            (incident_id,)).fetchall()


def record_hits(token_ids: list[int], incident_id: int | None, provider: str, source: str) -> None:
    with get_connection() as conn:
        for token_id in token_ids:
            conn.execute("INSERT INTO honeytoken_hits (honeytoken_id, incident_id, provider, source) VALUES (%s, %s, %s, %s)",
                         (token_id, incident_id, provider[:80], source[:255]))


_find_real = find   # tests: the db fixture stubs find(); this keeps the real one reachable
