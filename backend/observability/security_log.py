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
import logging.handlers
import os
import socket
import time
from urllib.parse import urlparse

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
            clean[key] = [v for v in value if isinstance(v, (str, int, float))][:50]
        elif isinstance(value, str):
            clean[key] = value[:120]
        elif isinstance(value, ALLOWED_VALUE_TYPES):
            clean[key] = value
    return clean


def event(name: str, **fields) -> dict:
    """One security event: the sanitized fields + its ECS classification (event_catalog.py), counted in the
    metrics (metrics.py)."""
    from observability import event_catalog
    from observability import metrics
    record = {"ts": round(time.time(), 3), "event": name, **sanitize(fields), **event_catalog.ecs(name)}
    metrics.inc("nexguard_security_events_total", "Security events by name (see event_catalog.py)", event=name)
    _logger.info(json.dumps(record, ensure_ascii=False, sort_keys=True))
    return record


# ------------------------------------------------------------------ SIEM forwarding
def syslog_target(raw: str | None) -> tuple[str, int, socket.SocketKind] | None:
    """SECURITY_LOG_SYSLOG = udp://host:514 or tcp://host:514 -> (host, port, socket type).
    ValueError for anything else (checked at start-up by config_check)."""
    if not raw:
        return None
    parts = urlparse(raw.strip())
    if parts.scheme not in ("udp", "tcp") or not parts.hostname:
        raise ValueError("SECURITY_LOG_SYSLOG πρέπει να είναι udp://host:port ή tcp://host:port")
    return parts.hostname, parts.port or 514, socket.SOCK_DGRAM if parts.scheme == "udp" else socket.SOCK_STREAM


def configure_forwarding() -> bool:
    """Also send every security event (the same sanitized JSON line) to a SIEM over syslog
    (RFC 3164 framing, facility AUTH). Idempotent. Returns True when a forwarder is active.
    A SIEM that is down never affects the API (logging errors are swallowed by the handler)."""
    target = syslog_target(os.getenv("SECURITY_LOG_SYSLOG"))
    if target is None:
        return False
    if any(getattr(h, "_nexguard_siem", False) for h in _logger.handlers):
        return True
    host, port, kind = target
    handler = logging.handlers.SysLogHandler(address=(host, port), socktype=kind,
                                             facility=logging.handlers.SysLogHandler.LOG_AUTH)
    handler.setFormatter(logging.Formatter("nexguard: %(message)s"))
    setattr(handler, "_nexguard_siem", True)  # noqa: B010 - marker attribute on a stdlib handler
    _logger.addHandler(handler)
    _logger.setLevel(logging.INFO)
    return True
