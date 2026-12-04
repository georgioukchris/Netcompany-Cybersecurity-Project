"""Validation of the incident-queue filters (Admin Console list and CSV export).

Each query-string filter is parsed here into the named parameters of database._SEARCH_SQL.
Adding a filter: a parser line in parse_filters + its clause in _SEARCH_SQL (+ the key in
database.INCIDENT_FILTER_KEYS)."""
from __future__ import annotations

import json
from datetime import datetime

from fastapi import HTTPException

from dlp.intelligence import CATEGORIES, THREAT_TYPES

STATUSES = ("OPEN", "ACKNOWLEDGED", "INVESTIGATING", "RESOLVED")
ACTIVE = ("OPEN", "ACKNOWLEDGED", "INVESTIGATING")
RISKS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
CATEGORY_TYPES = {key: list(c["types"]) for key, c in CATEGORIES.items()} | {"THREAT": sorted(THREAT_TYPES)}


def types_path(types: list[str]) -> str:
    """jsonpath "some finding has one of these types" (served by the GIN index on findings).
    The types come only from CATEGORY_TYPES (fixed identifiers), and are JSON-quoted anyway."""
    if not all(t.replace("_", "").isalnum() for t in types):
        raise ValueError("unexpected finding type")
    return "$[*] ? (" + " || ".join(f"@.type == {json.dumps(t)}" for t in types) + ")"


def _bad(name: str):
    raise HTTPException(status_code=422, detail=f"Μη έγκυρο φίλτρο: {name}")


def _like(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _date(value: str | None, name: str) -> str | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).isoformat()
    except ValueError:
        _bad(name)


def parse_filters(status: str | None = None, risk: str | None = None, provider: str | None = None,
                  category: str | None = None, q: str | None = None,
                  since: str | None = None, until: str | None = None, person: str | None = None) -> tuple[dict, bool]:
    """(filters for database.search_incidents, triage order?). Unknown values -> 422.
    Free text (q) searches the incident number, the AI tool and the assignee, never the person: one
    person's incidents are the `person` filter, which the route allows only under an authorised
    investigation (ν. 4624/2019)."""
    f: dict = {}
    status = (status or "").strip().upper()
    if status == "ACTIVE":
        f["statuses"] = list(ACTIVE)
    elif status:
        if status not in STATUSES:
            _bad("status")
        f["statuses"] = [status]
    if risk:
        if risk.upper() not in RISKS:
            _bad("risk")
        f["risk"] = risk.upper()
    if provider:
        if len(provider) > 100:
            _bad("provider")
        f["provider"] = provider            # exact match on the stored tool name (bound parameter)
    if category:
        if category.upper() not in CATEGORY_TYPES:
            _bad("category")
        f["types"] = CATEGORY_TYPES[category.upper()]
        f["types_path"] = types_path(f["types"])
    text = (q or "").strip()[:100]
    if text:
        f["q"] = _like(text)
        f["q_id"] = int(text.lstrip("#")) if text.lstrip("#").isdigit() and len(text) < 18 else None
    person = (person or "").strip()
    if len(person) > 200:
        _bad("person")
    f["person"] = person or None
    f["since"], f["until"] = _date(since, "since"), _date(until, "until")
    triage = f.get("statuses") is not None and set(f["statuses"]) <= set(ACTIVE)
    return f, triage
