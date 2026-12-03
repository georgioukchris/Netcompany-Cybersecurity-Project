"""Policy as data: versioned DLP rules with per-team overrides, what-if simulation and canary roll-out.

Life of a version:  draft  --simulate-->  canary (some teams)  -->  active  -->  retired
- A draft is edited freely; nothing uses it. simulate() replays the last N days of incidents (finding
  types and the team only; no text was ever stored) under the draft and reports what would change.
- canary: the version applies only to the listed teams; everyone else keeps the active version.
- activate: it applies to everyone; the previous active (and any canary) is retired.
- Rolling back = a new version with the old rules (versions only move forward, so the extension can
  refuse an older version: anti-rollback).
Guardrails: no version may set a type weaker than its catalogue floor (credentials, card data,
uninspectable files, protected documents stay BLOCK). Every change goes to the audit ledger.
"""
from __future__ import annotations

import threading
import time
from typing import Any

from observability import ledger
from core.database import get_connection, one
from dlp.datatypes import BY_KEY, STRICTNESS
from dlp.policy import POLICY_RULES, evaluate_policy, policy_fingerprint
from psycopg.types.json import Jsonb

CACHE_S = 10.0
_cache: dict[str, Any] = {"at": -1e9, "active": None, "canary": None, "failed": False}
_lock = threading.Lock()
VERSION_COLS = "id, state, rules, team_overrides, canary_teams, fingerprint, note, created_by, created_at, activated_at"


class PolicyError(ValueError):
    """A rule set that is not allowed (unknown type / action, or weaker than a guardrail)."""


def validate(rules: dict[str, str], team_overrides: dict[str, dict[str, str]] | None = None) -> None:
    problems = []
    for scope, rs in [("", rules), *((f"{team}: ", r) for team, r in (team_overrides or {}).items())]:
        for key, action in rs.items():
            t = BY_KEY.get(key)
            if t is None:
                problems.append(f"{scope}άγνωστος τύπος {key}")
            elif action not in STRICTNESS:
                problems.append(f"{scope}{key}: άγνωστη ενέργεια {action}")
            elif t.floor and STRICTNESS[action] < STRICTNESS[t.floor]:
                problems.append(f"{scope}{key}: δεν επιτρέπεται πιο χαλαρό από {t.floor}")
    for team in (team_overrides or {}):
        if not team or len(team) > 60:
            problems.append("μη έγκυρο όνομα ομάδας")
    if problems:
        raise PolicyError("; ".join(problems))


def _full(rules: dict[str, str]) -> dict[str, str]:
    """Every catalogue type gets a rule (missing ones keep the default)."""
    return {**POLICY_RULES, **rules}


# ------------------------------------------------------------------ reading (cached)
def _load() -> dict[str, Any]:
    now = time.monotonic()
    with _lock:
        if now - _cache["at"] < CACHE_S:
            return dict(_cache)
    try:
        with get_connection() as conn:
            rows = conn.execute(f"SELECT {VERSION_COLS} FROM policy_versions WHERE state IN ('active', 'canary')").fetchall()  # noqa: S608  # nosec B608 - constant column list
    except Exception:
        # Database unavailable: keep the last versions read (or the catalogue defaults) and try again
        # only after CACHE_S. Without this every scan would wait DB_POOL_TIMEOUT_S while it is down.
        with _lock:
            _cache["at"] = now
            _cache["failed"] = True
        raise
    fresh = {"at": now, "active": None, "canary": None, "failed": False}
    for r in rows:
        fresh[r["state"]] = r
    with _lock:
        _cache.update(fresh)
    return fresh


def invalidate() -> None:
    with _lock:
        _cache["at"] = -1e9


def effective(team: str | None = None) -> tuple[dict[str, str], str]:
    """(rules, version label) in force for a team. Label: "v<id>-<fingerprint>" or "default-<fingerprint>"."""
    try:
        loaded = _load()
    except Exception:   # noqa: BLE001 - no database / no table yet
        with _lock:
            loaded = dict(_cache)       # last versions read, if any; else the catalogue defaults below
    version = loaded["active"]
    canary = loaded["canary"]
    if canary and team and team in (canary["canary_teams"] or []):
        version = canary
    if version is None:
        return dict(POLICY_RULES), f"default-{policy_fingerprint(POLICY_RULES)}"
    rules = _full(version["rules"])
    if team and team in (version["team_overrides"] or {}):
        rules = {**rules, **version["team_overrides"][team]}
    return rules, f"v{version['id']}-{version['fingerprint']}"


# ------------------------------------------------------------------ changes (admin)
def list_versions(limit: int = 50) -> list[dict]:
    with get_connection() as conn:
        return conn.execute(f"SELECT {VERSION_COLS} FROM policy_versions ORDER BY id DESC LIMIT %s", (limit,)).fetchall()  # noqa: S608  # nosec B608 - constant column list


def get(version_id: int) -> dict | None:
    with get_connection() as conn:
        return conn.execute(f"SELECT {VERSION_COLS} FROM policy_versions WHERE id = %s", (version_id,)).fetchone()  # noqa: S608  # nosec B608 - constant column list


def create_draft(changes: dict[str, str], team_overrides: dict[str, dict[str, str]] | None, note: str | None,
                 actor: str) -> dict:
    """A draft = the rules in force now (active version, else the defaults) + the changes."""
    base, _ = effective(None)
    rules = {**base, **changes}
    validate(rules, team_overrides)
    with get_connection() as conn, conn.transaction():
        row = one(conn.execute(f"""INSERT INTO policy_versions (rules, team_overrides, fingerprint, note, created_by)
                                  VALUES (%s, %s, %s, %s, %s) RETURNING {VERSION_COLS}""",  # noqa: S608  # nosec B608 - constant column list
                               (Jsonb(rules), Jsonb(team_overrides or {}), policy_fingerprint(rules), (note or "")[:300],
                                actor[:254])))
        ledger.record(conn, "policy", "POLICY_DRAFT", actor, f"policy:v{row['id']}")
    return row


def update_draft(version_id: int, changes: dict[str, str], team_overrides: dict[str, dict[str, str]] | None,
                 actor: str) -> dict:
    with get_connection() as conn, conn.transaction():
        row = conn.execute("SELECT state, rules, team_overrides FROM policy_versions WHERE id = %s FOR UPDATE",
                           (version_id,)).fetchone()
        if row is None:
            raise LookupError(version_id)
        if row["state"] != "draft":
            raise PolicyError("Αλλάζει μόνο ένα draft· για αλλαγή φτιάξε νέα έκδοση.")
        rules = {**row["rules"], **changes}
        overrides = row["team_overrides"] if team_overrides is None else team_overrides
        validate(rules, overrides)
        updated = one(conn.execute(f"""UPDATE policy_versions SET rules = %s, team_overrides = %s, fingerprint = %s
                                      WHERE id = %s RETURNING {VERSION_COLS}""",  # noqa: S608  # nosec B608 - constant column list
                                   (Jsonb(rules), Jsonb(overrides), policy_fingerprint(rules), version_id)))
        ledger.record(conn, "policy", "POLICY_EDIT", actor, f"policy:v{version_id}")
    return updated


def _transition(version_id: int, actor: str, to_state: str, canary_teams: list[str] | None = None) -> dict:
    with get_connection() as conn, conn.transaction():
        row = conn.execute("SELECT state FROM policy_versions WHERE id = %s FOR UPDATE", (version_id,)).fetchone()
        if row is None:
            raise LookupError(version_id)
        if row["state"] not in ("draft", "canary"):
            raise PolicyError("Μόνο ένα draft ή canary μπορεί να ενεργοποιηθεί.")
        if to_state == "canary":
            if not canary_teams:
                raise PolicyError("Το canary χρειάζεται τουλάχιστον μία ομάδα.")
            conn.execute("UPDATE policy_versions SET state = 'retired' WHERE state = 'canary' AND id <> %s", (version_id,))
            conn.execute("UPDATE policy_versions SET state = 'canary', canary_teams = %s WHERE id = %s",
                         (Jsonb(sorted(set(canary_teams))), version_id))
        else:
            conn.execute("UPDATE policy_versions SET state = 'retired' WHERE state IN ('active', 'canary') AND id <> %s",
                         (version_id,))
            conn.execute("UPDATE policy_versions SET state = 'active', activated_at = NOW() WHERE id = %s", (version_id,))
        ledger.record(conn, "policy", f"POLICY_{to_state.upper()}", actor, f"policy:v{version_id}")
        row = one(conn.execute(f"SELECT {VERSION_COLS} FROM policy_versions WHERE id = %s", (version_id,)))  # noqa: S608  # nosec B608 - constant column list
    invalidate()
    return row


def start_canary(version_id: int, teams: list[str], actor: str) -> dict:
    return _transition(version_id, actor, "canary", teams)


def activate(version_id: int, actor: str) -> dict:
    return _transition(version_id, actor, "active")


def rollback(to_version_id: int, actor: str) -> dict:
    """A NEW version with the rules of an older one, activated at once (versions only move forward)."""
    old = get(to_version_id)
    if old is None:
        raise LookupError(to_version_id)
    draft = create_draft(old["rules"], old["team_overrides"], f"rollback σε v{to_version_id}", actor)
    return activate(draft["id"], actor)


# ------------------------------------------------------------------ what-if
def simulate(version_id: int, days: int = 30, sample: int = 20_000) -> dict:
    """Replay recent incidents (types + team only) under a version: how many decisions would change, and
    in which direction. Nothing is re-scanned and no text is needed (none was ever stored)."""
    version = get(version_id)
    if version is None:
        raise LookupError(version_id)
    with get_connection() as conn:
        rows = conn.execute("""SELECT user_id, action, findings FROM incidents
                               WHERE created_at > NOW() - make_interval(days => %s) AND findings <> '[]'::jsonb
                               ORDER BY id DESC LIMIT %s""", (days, sample)).fetchall()
    changes: dict[str, int] = {}
    types_behind: dict[str, int] = {}
    stricter = looser = 0
    for r in rows:
        team = r["user_id"][5:] if str(r["user_id"]).startswith("team:") else None
        rules = _full(version["rules"])
        if team and team in (version["team_overrides"] or {}):
            rules = {**rules, **version["team_overrides"][team]}
        before = r["action"] if r["action"] != "PSEUDONYMIZE" else "REDACT"
        after = evaluate_policy(r["findings"] or [], rules)["action"]
        if after == before:
            continue
        changes[f"{before}->{after}"] = changes.get(f"{before}->{after}", 0) + 1
        if STRICTNESS.get(after, 0) > STRICTNESS.get(before, 0):
            stricter += 1
        else:
            looser += 1
        for f in r["findings"] or []:
            types_behind[f["type"]] = types_behind.get(f["type"], 0) + 1
    return {"version": version_id, "days": days, "incidents": len(rows), "changed": stricter + looser,
            "stricter": stricter, "looser": looser, "transitions": dict(sorted(changes.items())),
            "types": dict(sorted(types_behind.items(), key=lambda kv: -kv[1])[:10])}
