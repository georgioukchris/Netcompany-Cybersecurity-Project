"""Secure AI Chat gateway (ai/gateway.py): provider registry, model list, timeout, concurrency."""
import os

import pytest

from security import fastapi_shim

fastapi_shim.install()
os.environ.setdefault("DATABASE_URL", "postgresql://unused")
import limits  # noqa: E402
from ai import gateway, gemini  # noqa: E402
from api import routes_scan  # noqa: E402
from security.test_api_endpoints import expect_status  # noqa: E402


def fake_provider(calls, result="ok"):
    return gateway.Provider(name="Fake", models=lambda: ["m1", "m2"],
                            generate=lambda msgs, model, timeout: calls.append((model, timeout)) or result)


def test_models_come_from_the_environment(monkeypatch):
    """GEMINI_MODELS (or GEMINI_MODEL) decides what the dashboard offers; first = default.
    Expected: the configured list, without duplicates"""
    monkeypatch.delenv("GEMINI_MODELS", raising=False)
    monkeypatch.setenv("GEMINI_MODEL", "gemini-2.5-pro")
    assert gemini.models() == ["gemini-2.5-pro"]
    monkeypatch.setenv("GEMINI_MODELS", "gemini-2.5-flash, gemini-2.5-pro,gemini-2.5-flash")
    assert gemini.models() == ["gemini-2.5-flash", "gemini-2.5-pro"]
    assert gateway.supported()["gemini"]["models"] == ["gemini-2.5-flash", "gemini-2.5-pro"]


def test_chat_uses_the_default_model_and_the_timeout(monkeypatch):
    calls = []
    monkeypatch.setitem(gateway.PROVIDERS, "fake", fake_provider(calls))
    assert gateway.chat("fake", None, [{"role": "user", "content": "x"}]) == "ok"
    assert calls == [("m1", gateway.AI_TIMEOUT_S)]


@pytest.mark.parametrize("case", [{"provider": "nope", "model": None, "desc": "unknown provider"},
                                  {"provider": "fake", "model": "m9", "desc": "unknown model"}])
def test_unknown_provider_or_model_is_refused(monkeypatch, case):
    monkeypatch.setitem(gateway.PROVIDERS, "fake", fake_provider([]))
    with pytest.raises(ValueError):
        gateway.chat(case["provider"], case["model"], [])


def test_saturated_ai_slots_answer_busy(monkeypatch):
    """A hanging provider cannot take every worker: beyond AI_MAX_CONCURRENT calls get Busy (503).
    Expected: limits.Busy, provider not called"""
    calls = []
    monkeypatch.setitem(gateway.PROVIDERS, "fake", fake_provider(calls))
    monkeypatch.setattr(gateway, "ai_gate", limits.ConcurrencyGate(slots=1, wait_seconds=0.01))
    with gateway.ai_gate.slot():
        with pytest.raises(limits.Busy):
            gateway.chat("fake", None, [])
    assert calls == []


def test_timeout_is_bounded():
    assert 5 <= gateway.AI_TIMEOUT_S <= 120


def test_readiness_reports_database_state(monkeypatch):
    """/health/ready is 503 when PostgreSQL is unreachable, 200 when it answers.
    Expected: 503 without details, then ready"""
    def down():
        raise OSError("connection refused")
    monkeypatch.setattr(routes_scan, "get_connection", down)
    expect_status(routes_scan.health_ready, 503)

    class Conn:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def execute(self, sql): return None
    monkeypatch.setattr(routes_scan, "get_connection", lambda: Conn())
    assert routes_scan.health_ready()["status"] == "ready"
