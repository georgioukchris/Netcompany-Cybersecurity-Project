"""AI provider gateway for the Secure AI Chat.

Every provider is an entry in PROVIDERS: a display name, the models it offers and a `generate`
function (messages, model, timeout_s) -> text. Adding a provider = one module in ai/ with its
`generate` and one entry here; /api/providers and the User Dashboard pick it up unchanged.

Calls are bounded twice: each provider client gets AI_TIMEOUT_S, and at most AI_MAX_CONCURRENT
calls run at once (a hanging provider cannot occupy every worker thread; extra calls get Busy -> 503).
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from collections.abc import Callable

from core import limits

from . import gemini

AI_TIMEOUT_S = max(5, min(int(os.getenv("AI_TIMEOUT_S", "30") or 30), 120))
ai_gate = limits.ConcurrencyGate(slots=max(1, int(os.getenv("AI_MAX_CONCURRENT", "4") or 4)), wait_seconds=2.0)


@dataclass(frozen=True)
class Provider:
    name: str
    models: Callable[[], list[str]]
    generate: Callable[[list[dict[str, str]], str, float], str]


PROVIDERS: dict[str, Provider] = {
    "gemini": Provider(name="Google Gemini", models=gemini.models, generate=gemini.generate_reply),
}


def supported() -> dict[str, dict]:
    """What /api/providers returns: {key: {name, models}} (first model = default)."""
    return {key: {"name": p.name, "models": p.models()} for key, p in PROVIDERS.items()}


def chat(provider: str, model: str | None, messages: list[dict[str, str]]) -> str:
    """ValueError for an unknown provider/model; limits.Busy when all AI slots are taken."""
    entry = PROVIDERS.get((provider or "").lower().strip())
    if entry is None:
        raise ValueError("Μη υποστηριζόμενος AI provider.")
    available = entry.models()
    if model and model not in available:
        raise ValueError("Μη υποστηριζόμενο μοντέλο.")
    with ai_gate.slot():
        return entry.generate(messages, model or available[0], AI_TIMEOUT_S)
