"""Request-size limits (413), rate limiting, concurrency gates, secure start-up configuration,
password policy and log sanitisation."""
import asyncio
import json

import pytest
from datetime import timedelta

from core import config_check
from core import limits
from observability import security_log
from security.helpers import each


def run_asgi(middleware_app, headers, chunks):
    sent, i = [], {"n": 0}

    async def receive():
        k = i["n"]; i["n"] += 1
        if k < len(chunks):
            return {"type": "http.request", "body": chunks[k], "more_body": k < len(chunks) - 1}
        return {"type": "http.disconnect"}

    async def send(msg):
        sent.append(msg)

    scope = {"type": "http", "path": "/api/scan", "headers": headers}
    asyncio.run(middleware_app(scope, receive, send))
    return sent


async def echo_app(scope, receive, send):
    body = b""
    while True:
        msg = await receive()
        body += msg.get("body", b"")
        if not msg.get("more_body"):
            break
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": str(len(body)).encode()})


def status_of(sent):
    return next(m["status"] for m in sent if m["type"] == "http.response.start")


def test_declared_oversized_body_gets_413():
    """A Content-Length above the limit is rejected before the body is read.
    Expected: 413"""
    mw = limits.BodySizeLimitMiddleware(echo_app, limit_for=lambda p: 100)
    assert status_of(run_asgi(mw, [(b"content-length", b"101")], [b"x" * 101])) == 413


def test_streamed_oversized_body_gets_413():
    """A chunked body that grows past the limit is cut off with 413.
    Expected: 413"""
    mw = limits.BodySizeLimitMiddleware(echo_app, limit_for=lambda p: 100)
    assert status_of(run_asgi(mw, [], [b"x" * 60, b"x" * 60])) == 413


def test_body_within_limit_passes():
    """Normal requests are unaffected.
    Expected: 200"""
    mw = limits.BodySizeLimitMiddleware(echo_app, limit_for=lambda p: 100)
    assert status_of(run_asgi(mw, [(b"content-length", b"10")], [b"x" * 10])) == 200


def test_malformed_content_length_rejected():
    """A non-numeric Content-Length is a malformed request.
    Expected: 400"""
    mw = limits.BodySizeLimitMiddleware(echo_app, limit_for=lambda p: 100)
    assert status_of(run_asgi(mw, [(b"content-length", b"abc")], [b""])) == 400


def test_file_endpoint_has_larger_but_bounded_limit():
    """Only the file-scan endpoint accepts large bodies, and still bounded.
    Expected: 15 MB for files, 2 MB elsewhere"""
    assert limits.max_body_for("/api/shadow/scan-file") == 15 * 1024 * 1024
    assert limits.max_body_for("/api/scan") == 2 * 1024 * 1024


def test_rate_limit_per_client():
    """A client exceeding its budget is throttled; other clients are not affected; tokens refill.
    Expected: deny after burst, allow other key, allow after refill"""
    b = limits.TokenBucket(rate=2, per=1, burst=2)
    assert b.allow("a", now=0) and b.allow("a", now=0) and not b.allow("a", now=0)
    assert b.allow("b", now=0)
    assert b.allow("a", now=1.0)


def test_concurrency_gate_rejects_when_full():
    """When all scan slots are busy, the next caller gets Busy (-> HTTP 503, extension fails closed).
    Expected: Busy"""
    gate = limits.ConcurrencyGate(slots=1, wait_seconds=0.01)
    with gate.slot(), pytest.raises(limits.Busy), gate.slot():
        pass


def test_insecure_configuration_refused():
    """The API refuses to start with weak, placeholder or legacy security settings.
    Expected: ConfigError"""
    def check(case):
        with pytest.raises(config_check.ConfigError):
            config_check.enforce(case["env"])
    each([
        {"desc": "old example admin token", "env": {"POSTGRES_PASSWORD": "x" * 40, "ADMIN_API_TOKEN": "change_this_admin_token"}},
        {"desc": "short database password", "env": {"POSTGRES_PASSWORD": "short"}},
        {"desc": "placeholder database password", "env": {"POSTGRES_PASSWORD": "replace_with_a_long_random_database_password"}},
        {"desc": "missing database password", "env": {}},
        {"desc": "low-entropy long secret", "env": {"POSTGRES_PASSWORD": "a" * 40}},
        {"desc": "legacy shared extension token", "env": {"POSTGRES_PASSWORD": "Zq8!" * 10, "SHADOW_INGEST_TOKEN": "my_token"}},
        {"desc": "weak demo password switch", "env": {"POSTGRES_PASSWORD": "Zq8!" * 10, "DEMO_ALLOW_WEAK_PASSWORD": "true"}},
        {"desc": "DEBUG on a public HTTPS deployment", "env": {"POSTGRES_PASSWORD": "Zq8!" * 10, "DEBUG": "true", "PUBLIC_BASE_URL": "https://x.gr"}},
    ], check)


def test_strong_configuration_accepted():
    """Strong random secrets pass the start-up check.
    Expected: no problems"""
    import secrets
    assert config_check.validate_environment({"POSTGRES_PASSWORD": secrets.token_urlsafe(32),
                                              "ADMIN_API_TOKEN": secrets.token_urlsafe(32),
                                              "ADMIN_API_TOKEN_EXPIRES": (config_check.today_utc() + timedelta(days=30)).isoformat(),
                                              "DATA_ENCRYPTION_KEY": secrets.token_urlsafe(32)}) == []


def test_encryption_key_is_required():
    """Encryption at rest cannot be switched off: no strong DATA_ENCRYPTION_KEY, no start.
    Expected: a DATA_ENCRYPTION_KEY problem"""
    def check(case):
        import secrets
        env = {"POSTGRES_PASSWORD": secrets.token_urlsafe(32)}
        if case["v"] is not None:
            env["DATA_ENCRYPTION_KEY"] = case["v"]
        assert any("DATA_ENCRYPTION_KEY" in p for p in config_check.validate_environment(env))
    each([{"v": None, "desc": "missing"}, {"v": "short", "desc": "too short"},
                                      {"v": "change_me", "desc": "placeholder"}], check)


def test_password_policy():
    """Weak passwords (including the old test/test demo account) are rejected.
    Expected: only the strong password passes"""
    def check(case):
        from identity import auth
        assert (auth.password_problem(case["pw"]) is None) == case["ok"]
    each([
        {"desc": "test", "pw": "test", "ok": False}, {"desc": "11 chars", "pw": "Abcdefgh12x", "ok": False},
        {"desc": "no digit", "pw": "Abcdefghijklm", "ok": False}, {"desc": "no upper", "pw": "abcdefghij12", "ok": False},
        {"desc": "common password", "pw": "Password123", "ok": False}, {"desc": "repetitive", "pw": "Aaaaaaaaaaa1", "ok": False},
        {"desc": "strong", "pw": "Vx7-kelp-Orbit-92", "ok": True},
    ], check)


def test_security_log_never_contains_content():
    """Structured security logs drop prompt text, values, secrets, mappings and file names.
    Expected: only metadata keys remain"""
    rec = security_log.event("scan", prompt="ΑΦΜ 094014201", text="secret", token="t", filename="a.pdf",
                             mapping={"[AFM_001]": "094014201"}, action="REDACT", types=["AFM"], chars=12)
    ecs = {"event.action", "event.category", "event.type", "event.outcome", "event.module"}   # classification only
    assert set(rec) == {"ts", "event", "action", "types", "chars"} | ecs
    assert "094014201" not in json.dumps(rec)
