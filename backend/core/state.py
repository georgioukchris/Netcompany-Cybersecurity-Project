"""Short-lived shared state: one interface, two backends.

What lives here: pending MFA sign-ins, Safe Redirect hand-offs, sign-in / reset rate limits, alert
de-duplication, and the outbox of things to deliver (alerts). With STATE_BACKEND=memory (default) it is
this process's memory: one worker, lost on restart (the behaviour before). With STATE_BACKEND=postgres it
is in PostgreSQL (database/migrations/0004_shared_state.sql): several workers / containers share it, a
restart loses nothing, and the outbox is durable (an alert queued before a crash is still delivered).

Callers use get_store() and never know which backend is behind it. A new kind of state = a namespace,
not new plumbing. Values are JSON objects; anything sensitive is encrypted by the caller (handoffs.py
encrypts the prompt with crypto_box), and the key-value / rate tables are UNLOGGED (not in the WAL, and
left out of backups: Makefile `make backup` uses --no-unlogged-table-data).
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Protocol

logger = logging.getLogger("nexguard.state")

Handler = Callable[[dict], None]
OUTBOX_RETRY_S = (5, 30, 120, 600, 1800)       # then the item is given up (dead letter, logged)


class StateStore(Protocol):
    persistent: bool

    def put(self, ns: str, key: str, value: dict, ttl: float) -> None: ...
    def get(self, ns: str, key: str) -> dict | None: ...
    def take(self, ns: str, key: str) -> dict | None: ...
    def update(self, ns: str, key: str, change: Callable[[dict], dict | None]) -> dict | None: ...
    def delete(self, ns: str, key: str) -> None: ...
    def count(self, ns: str) -> int: ...
    def first(self, ns: str, key: str, ttl: float) -> bool: ...
    def hits(self, ns: str, key: str, window: float, add: bool = False) -> int: ...
    def clear_hits(self, ns: str, key: str) -> None: ...
    def enqueue(self, topic: str, payload: dict) -> None: ...


# ====================================================================== memory
class MemoryStore:
    """This process only (the default). Bounded: at most `max_items` entries per namespace."""
    persistent = False

    def __init__(self, max_items: int = 5000):
        self.max_items = max_items
        self._kv: dict[str, dict[str, tuple[float, dict]]] = {}
        self._hits: dict[str, dict[str, list[float]]] = {}
        self._lock = threading.Lock()
        self._handlers: dict[str, Handler] = {}
        self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="outbox")

    def _space(self, ns: str, now: float) -> dict[str, tuple[float, dict]]:
        space = self._kv.setdefault(ns, {})
        for k in [k for k, (exp, _) in space.items() if exp <= now]:
            del space[k]
        return space

    def put(self, ns, key, value, ttl):
        now = time.monotonic()
        with self._lock:
            space = self._space(ns, now)
            if key not in space and len(space) >= self.max_items:      # drop the one that expires first
                del space[min(space, key=lambda k: space[k][0])]
            space[key] = (now + ttl, json.loads(json.dumps(value)))

    def get(self, ns, key):
        with self._lock:
            item = self._space(ns, time.monotonic()).get(key)
            return dict(item[1]) if item else None

    def take(self, ns, key):
        with self._lock:
            item = self._space(ns, time.monotonic()).pop(key, None)
            return item[1] if item else None

    def update(self, ns, key, change):
        with self._lock:
            space = self._space(ns, time.monotonic())
            item = space.get(key)
            if item is None:
                return None
            new = change(dict(item[1]))
            if new is None:
                del space[key]
            else:
                space[key] = (item[0], new)
            return new

    def delete(self, ns, key):
        with self._lock:
            self._kv.get(ns, {}).pop(key, None)

    def count(self, ns):
        with self._lock:
            return len(self._space(ns, time.monotonic()))

    def first(self, ns, key, ttl):
        now = time.monotonic()
        with self._lock:
            space = self._space(ns, now)
            if key in space:
                return False
            space[key] = (now + ttl, {})
            return True

    def hits(self, ns, key, window, add=False):
        now = time.monotonic()
        with self._lock:
            space = self._hits.setdefault(ns, {})
            recent = [t for t in space.get(key, ()) if now - t < window]
            if add:
                recent.append(now)
            if recent:
                space[key] = recent
            else:
                space.pop(key, None)
            return len(recent)

    def clear_hits(self, ns, key):
        with self._lock:
            self._hits.get(ns, {}).pop(key, None)

    def on(self, topic: str, handler: Handler) -> None:
        self._handlers[topic] = handler

    def enqueue(self, topic, payload):
        handler = self._handlers.get(topic)
        if handler is None:
            raise RuntimeError(f"no handler for {topic}")
        self._pool.submit(_run_memory_item, topic, handler, dict(payload))


def _run_memory_item(topic: str, handler: Handler, payload: dict) -> None:
    try:
        handler(payload)
    except Exception:  # one failing channel must not stop the outbox thread
        logger.exception("Outbox item %s failed (memory backend: not retried)", topic)


def one(cursor):
    from core.database import one as _one          # lazy, as above
    return _one(cursor)


# ====================================================================== PostgreSQL
class PostgresStore:
    """Shared by every worker / container. Uses the tables of migration 0004."""
    persistent = True

    def __init__(self):
        self._handlers: dict[str, Handler] = {}
        self._stop = threading.Event()
        self._worker: threading.Thread | None = None

    @staticmethod
    def _conn():
        from core.database import get_connection   # lazy: database imports nothing from here
        return get_connection()

    def put(self, ns, key, value, ttl):
        with self._conn() as conn:
            conn.execute("""INSERT INTO state_kv (ns, key, value, expires_at)
                            VALUES (%s, %s, %s, NOW() + make_interval(secs => %s))
                            ON CONFLICT (ns, key) DO UPDATE SET value = EXCLUDED.value, expires_at = EXCLUDED.expires_at""",
                         (ns, key, json.dumps(value), ttl))

    def get(self, ns, key):
        with self._conn() as conn:
            row = conn.execute("SELECT value FROM state_kv WHERE ns = %s AND key = %s AND expires_at > NOW()",
                               (ns, key)).fetchone()
        return row["value"] if row else None

    def take(self, ns, key):
        with self._conn() as conn:
            row = conn.execute("DELETE FROM state_kv WHERE ns = %s AND key = %s RETURNING value, expires_at > NOW() AS live",
                               (ns, key)).fetchone()
        return row["value"] if row and row["live"] else None

    def update(self, ns, key, change):
        with self._conn() as conn, conn.transaction():
            row = conn.execute("""SELECT value FROM state_kv WHERE ns = %s AND key = %s AND expires_at > NOW()
                                  FOR UPDATE""", (ns, key)).fetchone()
            if row is None:
                return None
            new = change(dict(row["value"]))
            if new is None:
                conn.execute("DELETE FROM state_kv WHERE ns = %s AND key = %s", (ns, key))
            else:
                conn.execute("UPDATE state_kv SET value = %s WHERE ns = %s AND key = %s", (json.dumps(new), ns, key))
            return new

    def delete(self, ns, key):
        with self._conn() as conn:
            conn.execute("DELETE FROM state_kv WHERE ns = %s AND key = %s", (ns, key))

    def count(self, ns):
        with self._conn() as conn:
            return int(one(conn.execute("SELECT COUNT(*) AS n FROM state_kv WHERE ns = %s AND expires_at > NOW()",
                                        (ns,)))["n"])

    def first(self, ns, key, ttl):
        with self._conn() as conn:
            conn.execute("DELETE FROM state_kv WHERE ns = %s AND key = %s AND expires_at <= NOW()", (ns, key))
            row = conn.execute("""INSERT INTO state_kv (ns, key, value, expires_at)
                                  VALUES (%s, %s, '{}', NOW() + make_interval(secs => %s))
                                  ON CONFLICT (ns, key) DO NOTHING RETURNING key""", (ns, key, ttl)).fetchone()
        return row is not None

    def hits(self, ns, key, window, add=False):
        with self._conn() as conn:
            if add:
                conn.execute("INSERT INTO state_hits (ns, key) VALUES (%s, %s)", (ns, key))
            return int(one(conn.execute("""SELECT COUNT(*) AS n FROM state_hits
                                           WHERE ns = %s AND key = %s AND at > NOW() - make_interval(secs => %s)""",
                                        (ns, key, window)))["n"])

    def clear_hits(self, ns, key):
        with self._conn() as conn:
            conn.execute("DELETE FROM state_hits WHERE ns = %s AND key = %s", (ns, key))

    def housekeeping(self, keep_hits_s: int = 86_400) -> None:
        with self._conn() as conn:
            conn.execute("DELETE FROM state_kv WHERE expires_at <= NOW()")
            conn.execute("DELETE FROM state_hits WHERE at < NOW() - make_interval(secs => %s)", (keep_hits_s,))

    # ---------------------------------------------------------------- durable outbox
    def on(self, topic: str, handler: Handler) -> None:
        self._handlers[topic] = handler

    def enqueue(self, topic, payload):
        with self._conn() as conn:
            conn.execute("INSERT INTO outbox (topic, payload) VALUES (%s, %s)", (topic, json.dumps(payload)))

    def deliver_due(self, limit: int = 20) -> int:
        """Deliver the due items once (any worker / container may run this: SKIP LOCKED)."""
        done = 0
        with self._conn() as conn, conn.transaction():
            items = conn.execute("""SELECT id, topic, payload, attempts FROM outbox
                                    WHERE delivered_at IS NULL AND failed_at IS NULL AND next_attempt_at <= NOW()
                                    ORDER BY id LIMIT %s FOR UPDATE SKIP LOCKED""", (limit,)).fetchall()
            for item in items:
                handler = self._handlers.get(item["topic"])
                try:
                    if handler is None:
                        raise RuntimeError(f"no handler for {item['topic']}")
                    handler(item["payload"])
                    conn.execute("UPDATE outbox SET delivered_at = NOW(), attempts = attempts + 1 WHERE id = %s",
                                 (item["id"],))
                    done += 1
                except Exception as exc:   # noqa: BLE001 - retried later, then given up and reported
                    attempt = item["attempts"] + 1
                    if attempt > len(OUTBOX_RETRY_S):
                        conn.execute("""UPDATE outbox SET attempts = %s, failed_at = NOW(), last_error = %s
                                        WHERE id = %s""", (attempt, type(exc).__name__, item["id"]))
                        from observability import security_log
                        security_log.event("outbox_gave_up", topic=item["topic"], attempts=attempt)
                    else:
                        conn.execute("""UPDATE outbox SET attempts = %s, last_error = %s,
                                        next_attempt_at = NOW() + make_interval(secs => %s) WHERE id = %s""",
                                     (attempt, type(exc).__name__, OUTBOX_RETRY_S[attempt - 1], item["id"]))
        return done

    def start(self, every_s: float = 2.0) -> None:
        if self._worker and self._worker.is_alive():
            return
        self._stop.clear()

        def loop():
            last_housekeeping = 0.0
            while not self._stop.wait(every_s):
                try:
                    self.deliver_due()
                    if time.monotonic() - last_housekeeping > 600:
                        self.housekeeping()
                        last_housekeeping = time.monotonic()
                except Exception:  # keep the outbox loop alive; the next round retries
                    logger.exception("Outbox worker round failed")

        self._worker = threading.Thread(target=loop, name="outbox", daemon=True)
        self._worker.start()

    def stop(self) -> None:
        self._stop.set()


# ====================================================================== selection
_store: Any = None
_store_lock = threading.Lock()
_handlers: dict[str, Handler] = {}


def backend_name() -> str:
    return (os.getenv("STATE_BACKEND") or "memory").strip().lower()


def get_store() -> StateStore:
    global _store  # noqa: PLW0603 - one store per process, chosen once from STATE_BACKEND
    if _store is None:
        with _store_lock:
            if _store is None:
                _store = PostgresStore() if backend_name() == "postgres" else MemoryStore()
                for topic, handler in _handlers.items():
                    _store.on(topic, handler)
    return _store


def use(store: Any) -> None:
    """Replace the store (tests, or an embedding application)."""
    global _store  # noqa: PLW0603 - see get_store
    with _store_lock:
        _store = store
        for topic, handler in _handlers.items():
            store.on(topic, handler)


def on(topic: str, handler: Handler) -> None:
    """Register what delivers an outbox topic (e.g. alerts.py registers "alert")."""
    _handlers[topic] = handler
    if _store is not None:
        _store.on(topic, handler)
