"""Real-time security alerts: honeytoken hits and CRITICAL incidents reach the security team
without anyone watching the Admin Console.

Extensible in two directions:
  * a new kind of alert = a key in EVENTS and one `notify(...)` call where it happens;
  * a new channel = a class with `name`, `configured()` and `send(alert)` added to CHANNELS.

Guarantees:
  * metadata only (event, incident id, AI service, source, risk, finding types, document label):
    never prompts, file contents, file names or sensitive values;
  * never on the request path: sending runs on a small background pool; a failing channel is
    retried (RETRY_WAITS_S), then logged as a security event (alert_failed, which also reaches the
    SIEM when SECURITY_LOG_SYSLOG is set); it never affects the scan;
  * bounded: the same (event, key) at most once per ALERT_DEDUP_SECONDS, and at most
    ALERT_MAX_PER_HOUR alerts in total (a flood becomes one "suppressed" log line).
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
import urllib.request
from datetime import datetime, UTC
from urllib.parse import urlparse

from core import state

logger = logging.getLogger("ai_shield")

EVENTS = {
    "honeytoken_hit": "Διαρροή προστατευμένου εγγράφου (honeytoken)",
    "critical_incident": "CRITICAL περιστατικό DLP",
}
WEBHOOK_TIMEOUT_S = 5
RETRY_WAITS_S = (2, 10, 30)          # a channel that is briefly down gets 3 more tries (background thread)


def _env_int(name: str, default: int) -> int:
    try:
        return max(0, int(os.getenv(name, str(default))))
    except ValueError:
        return default


def enabled_events() -> set[str]:
    raw = os.getenv("ALERT_EVENTS", ",".join(EVENTS))
    return {e.strip() for e in raw.split(",") if e.strip() in EVENTS}


def config_problems(env: dict[str, str]) -> list[str]:
    """Start-up validation (config_check): a webhook must be https (http only to this host)."""
    url = (env.get("ALERT_WEBHOOK_URL") or "").strip()
    if not url:
        return []
    parts = urlparse(url)
    local = parts.hostname in {"localhost", "127.0.0.1", "::1"}
    if parts.scheme != "https" and not (parts.scheme == "http" and local):
        return ["ALERT_WEBHOOK_URL πρέπει να είναι https:// (http επιτρέπεται μόνο για localhost)"]
    if not parts.hostname:
        return ["ALERT_WEBHOOK_URL δεν είναι έγκυρη διεύθυνση"]
    return []


# ------------------------------------------------------------------ channels
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):      # a webhook answer must not send us elsewhere
        return None


class WebhookChannel:
    """POST JSON to ALERT_WEBHOOK_URL. The body has a plain `text` line (accepted as is by Slack and
    Microsoft Teams / Power Automate incoming webhooks) plus the structured fields."""
    name = "webhook"

    def configured(self) -> bool:
        return bool(os.getenv("ALERT_WEBHOOK_URL", "").strip()) and not config_problems(dict(os.environ))

    def send(self, alert: dict) -> None:
        url = os.getenv("ALERT_WEBHOOK_URL", "").strip()
        if not url:
            raise OSError("ALERT_WEBHOOK_URL is no longer set")
        body = json.dumps({"text": alert["text"], **alert}, ensure_ascii=False).encode()
        req = urllib.request.Request(url, data=body, method="POST",  # noqa: S310 - https enforced in config_problems
                                     headers={"Content-Type": "application/json", "User-Agent": "NexGuard-Alerts"})
        opener = urllib.request.build_opener(_NoRedirect)
        with opener.open(req, timeout=WEBHOOK_TIMEOUT_S) as resp:   # nosec B310 - https enforced in config_problems
            if resp.status >= 300:
                raise OSError(f"webhook answered {resp.status}")


class EmailChannel:
    """E-mail to ALERT_EMAILS (comma-separated) through the SMTP settings used for invitations."""
    name = "email"

    def recipients(self) -> list[str]:
        return [a.strip() for a in os.getenv("ALERT_EMAILS", "").split(",") if "@" in a]

    def configured(self) -> bool:
        return bool(self.recipients() and os.getenv("SMTP_HOST"))

    def send(self, alert: dict) -> None:
        from identity import auth                                    # lazy: auth imports the database layer
        lines = [alert["text"], ""] + [f"{k}: {v}" for k, v in alert.items() if k not in {"text"} and v not in (None, [])]
        for to in self.recipients():
            if not auth.send_mail(to, f"NexGuard · {alert['title']}", "\n".join(lines)):
                raise OSError("e-mail not sent")


CHANNELS: list = [WebhookChannel(), EmailChannel()]


# ------------------------------------------------------------------ dispatch
_lock = threading.Lock()
_recent: dict[tuple[str, str], float] = {}
_sent_times: list[float] = []


def _allowed(event: str, key: str, now: float) -> bool:
    dedup, per_hour = _env_int("ALERT_DEDUP_SECONDS", 300), _env_int("ALERT_MAX_PER_HOUR", 30)
    store = state.get_store()
    if store.persistent:                # shared by every worker / container
        if store.hits("alert_rate", "all", 3600) >= per_hour or not store.first("alert_dedup", f"{event}|{key}", dedup):
            return False
        store.hits("alert_rate", "all", 3600, add=True)
        return True
    with _lock:
        for k, t in list(_recent.items()):
            if now - t > dedup:
                del _recent[k]
        _sent_times[:] = [t for t in _sent_times if now - t < 3600]
        if (event, key) in _recent or len(_sent_times) >= per_hour:
            return False
        _recent[(event, key)] = now
        _sent_times.append(now)
        return True


def build(event: str, **fields) -> dict:
    """The alert as sent: only the whitelisted metadata fields."""
    keep = ("incident_id", "provider", "source", "risk", "action", "finding_types", "documents")
    alert = {"event": event, "title": EVENTS[event],
             "time": datetime.now(UTC).isoformat(timespec="seconds"),
             **{k: fields.get(k) for k in keep if fields.get(k) not in (None, "", [])}}
    base = (os.getenv("PUBLIC_BASE_URL") or "").rstrip("/")
    if base and alert.get("incident_id"):
        alert["link"] = f"{base}/admin/#investigations"
    where = " · ".join(str(alert[k]) for k in ("provider", "source") if alert.get(k))
    docs = f" · έγγραφο: {', '.join(alert['documents'])}" if alert.get("documents") else ""
    alert["text"] = f"🚨 NexGuard · {alert['title']} · #{alert.get('incident_id', '—')} · {where}{docs}"
    return alert


def _with_documents(event: str, fields: dict) -> dict:
    if event == "honeytoken_hit" and fields.get("incident_id") and "documents" not in fields:
        try:
            from dlp import honeytokens
            fields["documents"] = [h["label"] for h in honeytokens.hits_for_incident(fields["incident_id"])]
        except Exception:  # the labels only enrich the alert; it is still sent
            logger.exception("Alert: could not read the honeytoken labels")
    return fields


def _deliver(event: str, fields: dict) -> None:
    """Memory backend: every configured channel, with in-process retries (RETRY_WAITS_S)."""
    alert = build(event, **_with_documents(event, fields))
    for channel in CHANNELS:
        if not channel.configured():
            continue
        for attempt, wait in enumerate((*RETRY_WAITS_S, None), start=1):
            try:
                channel.send(alert)
                break
            except Exception as exc:   # noqa: BLE001 - any channel failure is retried, then reported
                if wait is None:
                    logger.warning("Alert via %s failed after %s attempts: %s", channel.name, attempt, type(exc).__name__)
                    from observability import security_log            # lazy: avoid an import cycle at start-up
                    security_log.event("alert_failed", channel=channel.name, alert=event, attempts=attempt)
                else:
                    time.sleep(wait)


def enqueue(event: str, fields: dict) -> None:
    """Hand an alert to the outbox (no de-duplication here; notify() does that)."""
    store = state.get_store()
    if store.persistent:
        # Durable outbox: one item per channel, so a retry never re-sends to a channel that got it.
        for channel in CHANNELS:
            if channel.configured():
                store.enqueue("alert", {"event": event, "fields": dict(fields), "channel": channel.name})
    else:
        store.enqueue("alert", {"event": event, "fields": dict(fields)})


def notify(event: str, key: str = "", **fields) -> bool:
    """Queue an alert. Returns True when it was queued (enabled, a channel configured, not
    deduplicated or rate-limited). Never raises and never blocks the caller."""
    try:
        if event not in enabled_events() or not any(c.configured() for c in CHANNELS):
            return False
        if not _allowed(event, key or str(fields.get("incident_id", "")), time.monotonic()):
            logger.info("Alert %s suppressed (duplicate or hourly limit)", event)
            return False
        enqueue(event, fields)
        return True
    except Exception:  # an alert must never fail the request that raised it
        logger.exception("Alert could not be queued")
        return False


def _deliver_item(item: dict) -> None:
    """Outbox handler. With a channel: one attempt on that channel (a failure raises, the outbox retries
    with back-off and finally gives up and reports). Without: the in-process delivery of the memory backend."""
    if "channel" not in item:
        _deliver(item["event"], item["fields"])
        return
    channel = next((c for c in CHANNELS if c.name == item["channel"]), None)
    if channel is None or not channel.configured():
        return                                  # channel removed since: nothing to do
    channel.send(build(item["event"], **_with_documents(item["event"], dict(item["fields"]))))


state.on("alert", _deliver_item)
