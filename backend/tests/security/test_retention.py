"""Data retention (retention.py): setting validation, start-up refusal, fixed SQL, scheduling."""
import asyncio

import pytest

from core import config_check
from core import retention
from security.helpers import each


def test_valid_retention_values():
    """DATA_RETENTION_DAYS accepts 0 or a whole number of days >= 30.
    Expected: the parsed value"""
    def check(case):
        assert retention.parse_days(case["raw"]) == case["days"]
    each([
        {"raw": None, "days": 365, "desc": "unset -> default 365"},
        {"raw": "", "days": 365, "desc": "empty -> default 365"},
        {"raw": "0", "days": 0, "desc": "0 -> keep everything"},
        {"raw": "30", "days": 30, "desc": "minimum"},
        {"raw": " 730 ", "days": 730, "desc": "spaces ignored"},
    ], check)


def test_invalid_retention_values_stop_the_server():
    """A value that could wipe history by mistake (e.g. "3") or is not a number refuses start-up.
    Expected: ValueError and a config problem"""
    def check(case):
        with pytest.raises(ValueError):
            retention.parse_days(case["raw"])
        env = {"POSTGRES_PASSWORD": "Zq8!" * 10, "DATA_RETENTION_DAYS": case["raw"]}
        assert any("DATA_RETENTION_DAYS" in p for p in config_check.validate_environment(env))
    each([{"raw": r, "desc": f"rejected: {r!r}"} for r in ("3", "29", "-1", "1.5", "abc", "365d")], check)


def test_purge_statements_are_fixed_and_parameterised():
    """Every purge is a constant DELETE with the age as a bound parameter (no SQL from strings).
    Expected: one %s per statement, the table named in it"""
    for table, sql in retention.PURGES:
        assert sql.startswith(f"DELETE FROM {table} WHERE ") and sql.count("%s") == 1  # noqa: S608 - a comparison, no query
    tables = [t for t, _ in retention.PURGES]
    assert tables.index("honeytoken_hits") < tables.index("incidents")
    assert not {"app_users", "honeytokens", "shadow_ai_tools"} & set(tables)
    installs = dict(retention.PURGES)["extension_installs"]
    assert "revoked_at" in installs and "expires_at" in installs     # only dead installs


def test_purge_runs_each_statement_with_the_days(monkeypatch):
    calls = []

    class Conn:
        def __enter__(self): return self
        def __exit__(self, *a): return False

        def execute(self, sql, params):
            calls.append((sql, params))
            return type("R", (), {"rowcount": 2})()
    monkeypatch.setattr(retention, "get_connection", lambda: Conn())
    removed = retention.purge(90)
    assert [p for _, p in calls] == [(90,)] * len(retention.PURGES)
    assert removed == {t: 2 for t, _ in retention.PURGES}
    calls.clear()
    assert retention.purge(0) == {} and calls == []


def test_a_failed_purge_does_not_stop_the_daily_task(monkeypatch):
    """The background task logs a failure and keeps its schedule.
    Expected: purge attempted again after the interval"""
    attempts = []

    def failing():
        attempts.append(1)
        raise RuntimeError("db down")

    async def fast_sleep(_):
        if len(attempts) >= 2:
            raise asyncio.CancelledError
    monkeypatch.setattr(retention, "purge", failing)
    monkeypatch.setattr(retention.asyncio, "sleep", fast_sleep)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(retention.run_daily())
    assert len(attempts) == 2
