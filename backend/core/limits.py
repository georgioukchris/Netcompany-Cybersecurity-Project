"""Abuse resistance: request-size limits (HTTP 413), per-client rate limiting and
concurrency gates for CPU-heavy work. Pure Python / ASGI, no framework dependency,
so it can be unit-tested without FastAPI.
"""
from __future__ import annotations

import json
import threading
import time
from contextlib import contextmanager

# ------------------------------------------------------------------ request size
DEFAULT_MAX_BODY = 2 * 1024 * 1024            # JSON APIs (chat: 20 messages x 20k chars, UTF-8)
PATH_MAX_BODY = {
    "/api/shadow/scan-file": 15 * 1024 * 1024,  # 10 MB file, base64-encoded (+33 %) + JSON
}


def max_body_for(path: str) -> int:
    return PATH_MAX_BODY.get(path, DEFAULT_MAX_BODY)


class BodySizeLimitMiddleware:
    """Rejects bodies larger than the per-path limit with 413, whether the client sends
    Content-Length or streams a chunked body (counted while it is read)."""

    def __init__(self, app, limit_for=max_body_for):
        self.app = app
        self.limit_for = limit_for

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        limit = self.limit_for(scope.get("path", ""))
        if (refusal := _declared_length_problem(scope, limit)) is not None:
            return await _json_error(send, *refusal)
        received = 0
        too_large = False

        async def limited_receive():
            nonlocal received, too_large
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    too_large = True
                    raise _BodyTooLarge()
            return message

        response_started = False

        async def tracking_send(message):
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except _BodyTooLarge:
            if not response_started:
                await _json_error(send, 413, f"Το αίτημα ξεπερνά το όριο των {limit // 1024} KB.")
        except Exception:  # re-raised unless it came from the oversized body
            if too_large and not response_started:
                await _json_error(send, 413, f"Το αίτημα ξεπερνά το όριο των {limit // 1024} KB.")
            else:
                raise


def _declared_length_problem(scope, limit: int) -> tuple[int, str] | None:
    """(status, message) when a Content-Length header is invalid or over the limit; None otherwise."""
    for name, value in scope.get("headers", []):
        if name != b"content-length":
            continue
        try:
            declared = int(value)
        except ValueError:
            return 400, "Μη έγκυρο Content-Length."
        if declared < 0:
            return 400, "Μη έγκυρο Content-Length."
        if declared > limit:
            return 413, f"Το αίτημα ξεπερνά το όριο των {limit // 1024} KB."
    return None


class _BodyTooLarge(Exception):
    pass


async def _json_error(send, status: int, detail: str):
    body = json.dumps({"detail": detail}, ensure_ascii=False).encode("utf-8")
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})


# ------------------------------------------------------------------ rate limiting
class TokenBucket:
    """Per-key token bucket: `rate` requests per `per` seconds, bursts up to `burst`.
    Thread-safe; idle keys are pruned so memory stays bounded."""

    def __init__(self, rate: int, per: float, burst: int | None = None, max_keys: int = 50_000,
                 name: str | None = None):
        self.name, self.rate, self.per = name, rate, per
        self.capacity = float(burst or rate)
        self.refill = rate / per
        self.max_keys = max_keys
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, cost: float = 1.0, now: float | None = None) -> bool:
        if self.name is not None and now is None:
            from core import state                           # lazy: state -> database
            store = state.get_store()
            if store.persistent:
                # Shared by every worker: at most `rate` requests per `per` seconds (sliding window).
                if store.hits(f"tb:{self.name}", key, self.per) >= self.rate:
                    return False
                store.hits(f"tb:{self.name}", key, self.per, add=True)
                return True
        now = time.monotonic() if now is None else now
        with self._lock:
            tokens, last = self._buckets.get(key, (self.capacity, now))
            tokens = min(self.capacity, tokens + (now - last) * self.refill)
            ok = tokens >= cost
            if ok:
                tokens -= cost
            self._buckets[key] = (tokens, now)
            if len(self._buckets) > self.max_keys:
                self._prune(now)
            return ok

    def retry_after(self, key: str) -> int:
        with self._lock:
            tokens, _ = self._buckets.get(key, (self.capacity, 0))
        return max(1, int((1 - tokens) / self.refill) + 1)

    def _prune(self, now: float):
        full_after = self.capacity / self.refill
        for k, (_, last) in list(self._buckets.items()):
            if now - last > full_after:
                del self._buckets[k]


# ------------------------------------------------------------------ concurrency
class Busy(Exception):
    """All scan slots are taken: the caller answers 503 (and the extension fails closed)."""


class ConcurrencyGate:
    def __init__(self, slots: int, wait_seconds: float = 2.0):
        self.slots = slots
        self.wait = wait_seconds
        self._sem = threading.BoundedSemaphore(slots)

    @contextmanager
    def slot(self):
        if not self._sem.acquire(timeout=self.wait):
            raise Busy()
        try:
            yield
        finally:
            self._sem.release()


# Shared instances used by the API.
scan_rate = TokenBucket(rate=60, per=60, burst=20, name="scan")        # text scans per client
file_rate = TokenBucket(rate=10, per=60, burst=5, name="file")        # file scans per client
enroll_rate = TokenBucket(rate=10, per=900, burst=5, name="enroll")      # enrolment attempts per IP
compliance_rate = TokenBucket(rate=120, per=60, burst=60, name="compliance")  # compliance changes per user
text_gate = ConcurrencyGate(slots=8)
file_gate = ConcurrencyGate(slots=2, wait_seconds=5.0)

# Total characters accepted in one scan request (prompt, or all chat messages together).
MAX_SCAN_REQUEST_CHARS = 50_000
