"""Test configuration.

* Adds backend/ to sys.path.
* regression/ holds the detection / policy / PDF / intelligence regression suites.
* If psycopg is not installed (offline CI sandbox), a minimal stub is registered ONLY so that
  pure functions in auth.py / database.py can be imported. No test talks to a database and no
  test bypasses authentication: the access-control decisions are tested in access.py /
  credentials.py, which have no database dependency.
* Every test's description, expected result and outcome is written to the JSON report named in
  $AI_SHIELD_TEST_REPORT (used to build SECURITY_TEST_RESULTS).
"""
import json
import os
import sys
import types

import pytest

BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, BACKEND)
# Test-only key for encryption at rest (crypto_box.py); production keys come from .env.
os.environ.setdefault("DATA_ENCRYPTION_KEY", "test-only-key-not-for-production-0123456789")

try:
    import psycopg
except ImportError:
    psycopg = types.ModuleType("psycopg")
    psycopg.connect = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("no database in unit tests"))
    psycopg.OperationalError = type("OperationalError", (Exception,), {})
    psycopg.Error = type("Error", (Exception,), {})
    psycopg.errors = types.SimpleNamespace(
        UniqueViolation=type("UniqueViolation", (psycopg.Error,), {}),
        UndefinedTable=type("UndefinedTable", (psycopg.Error,), {}),
        UndefinedColumn=type("UndefinedColumn", (psycopg.Error,), {}))

    class _Connection:
        """Stands in for psycopg.Connection / Cursor: subscriptable like the real generics, never connects."""
        def __class_getitem__(cls, _row):
            return cls

        @classmethod
        def connect(cls, *a, **k):
            raise RuntimeError("no database in unit tests")

    psycopg.Connection = psycopg.Cursor = _Connection
    rows = types.ModuleType("psycopg.rows")
    rows.dict_row = object()
    rows.DictRow = dict
    tjson = types.ModuleType("psycopg.types.json")
    tjson.Jsonb = lambda v: v
    ptypes = types.ModuleType("psycopg.types")
    sys.modules.update({"psycopg": psycopg, "psycopg.rows": rows, "psycopg.types": ptypes, "psycopg.types.json": tjson})

_RESULTS = []


def pytest_runtest_makereport(item, call):
    if call.when != "call" and not (call.when == "setup" and call.excinfo is not None):
        return
    doc = (item.function.__doc__ or "").strip().splitlines()
    what = doc[0] if doc else item.name
    expected = next((line.split(":", 1)[1].strip() for line in doc if line.strip().lower().startswith("expected:")), "")
    case = getattr(item, "callspec", None)
    if case is not None:
        for v in case.params.values():
            if isinstance(v, dict) and "desc" in v:
                what = f"{what} — {v['desc']}"
                expected = v.get("expect", expected) if isinstance(v.get("expect"), str) else expected
    outcome = "passed" if call.excinfo is None else ("skipped" if call.excinfo.typename == "Skipped" else "failed")
    _RESULTS.append({"id": item.nodeid, "what": what, "expected": expected, "outcome": outcome})


def pytest_sessionfinish(session, exitstatus):
    path = os.getenv("AI_SHIELD_TEST_REPORT")
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(_RESULTS, fh, ensure_ascii=False, indent=1)


@pytest.fixture(autouse=True)
def _fresh_state_store():
    """Every test starts with an empty short-lived state store (state.py, memory backend)."""
    from core import state
    state.use(state.MemoryStore())
