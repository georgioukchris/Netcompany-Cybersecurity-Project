"""Structured security logging (one JSON object per line).

Only metadata is allowed: event name, decision, finding TYPES/counts, client identity
(email / install id / team), sizes and timings. Free text is never logged; any field
whose name suggests content (prompt, text, value, secret, token, password, mapping,
content, filename) is rejected, so prompts, matched values, pseudonym mappings and
credentials cannot end up in the logs by accident.
"""
from __future__ import annotations

import json
import logging
import time

_logger = logging.getLogger("nexguard.security")
FORBIDDEN_KEYS = {"prompt", "text", "value", "values", "secret", "token", "password", "mapping", "vault",
                  "content", "content_base64", "filename", "file_name", "credential", "code", "messages"}
ALLOWED_VALUE_TYPES = (str, int, float, bool, type(None))


def sanitize(fields: dict) -> dict:
    clean = {}
    for key, value in fields.items():
        if key.lower() in FORBIDDEN_KEYS:
            continue
        if isinstance(value, (list, tuple)):
            value = [v for v in value if isinstance(v, (str, int, float))][:50]
        elif not isinstance(value, ALLOWED_VALUE_TYPES):
            continue
        if isinstance(value, str):
            value = value[:120]
        clean[key] = value
    return clean


def event(name: str, **fields) -> dict:
    record = {"ts": round(time.time(), 3), "event": name, **sanitize(fields)}
    _logger.info(json.dumps(record, ensure_ascii=False, sort_keys=True))
    return record
