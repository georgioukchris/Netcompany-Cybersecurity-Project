"""The Gemini adapter (ai/gemini.py) with a stand-in for the google-genai SDK: what the provider is sent
(roles, system instruction, timeout, model) and how a missing key / empty answer is handled. The real
SDK is never called from tests."""
import sys
import types

import pytest

from ai import gemini


class _Rec(dict):
    """Each SDK type just records its keyword arguments."""
    def __init__(self, **kw):
        super().__init__(**kw)
        self.__dict__.update(kw)


@pytest.fixture
def sdk(monkeypatch):
    sent = {}

    class Models:
        def generate_content(self, **kw):
            sent.update(kw)
            return types.SimpleNamespace(text=sent.get("_answer", "Καλημέρα."))

    class Client:
        def __init__(self, api_key, http_options):
            sent.update(api_key=api_key, timeout_ms=http_options.timeout)
            self.models = Models()

    genai_types = types.SimpleNamespace(HttpOptions=_Rec, Content=_Rec, Part=_Rec, GenerateContentConfig=_Rec,
                                        ContentUnionDict=dict)
    genai = types.ModuleType("google.genai")
    genai.Client, genai.types = Client, genai_types
    google = types.ModuleType("google")
    google.genai = genai
    monkeypatch.setitem(sys.modules, "google", google)
    monkeypatch.setitem(sys.modules, "google.genai", genai)
    monkeypatch.setitem(sys.modules, "google.genai.types", genai_types)
    monkeypatch.setenv("GEMINI_API_KEY", " test-key ")
    return sent


def test_conversation_is_sent_with_roles_system_instruction_and_timeout(sdk):
    """Expected: assistant turns become role "model", user turns "user"; the NexGuard system instruction
    and a low temperature are set; the timeout is passed in milliseconds; the key is trimmed"""
    msgs = [{"role": "user", "content": "Γεια"}, {"role": "assistant", "content": "Γεια σου"},
            {"role": "user", "content": "Τι ώρα είναι;"}]
    assert gemini.generate_reply(msgs, "gemini-2.5-flash", 12.5) == "Καλημέρα."
    assert sdk["api_key"] == "test-key" and sdk["timeout_ms"] == 12500 and sdk["model"] == "gemini-2.5-flash"
    assert [c.role for c in sdk["contents"]] == ["user", "model", "user"]
    assert sdk["contents"][2].parts[0].text == "Τι ώρα είναι;"
    assert sdk["config"].system_instruction == gemini.SYSTEM_INSTRUCTION and sdk["config"].temperature == 0.4


def test_missing_key_fails_before_any_call(sdk, monkeypatch):
    """Expected: RuntimeError naming the setting; the SDK client is never created"""
    monkeypatch.setenv("GEMINI_API_KEY", "  ")
    with pytest.raises(RuntimeError, match="GEMINI_API_KEY"):
        gemini.generate_reply([{"role": "user", "content": "x"}], "gemini-2.5-flash", 5)
    assert "api_key" not in sdk


def test_empty_answer_is_replaced_by_a_clear_message(sdk):
    """Expected: a provider answer with no text is never shown as an empty bubble"""
    sdk["_answer"] = None
    assert gemini.generate_reply([{"role": "user", "content": "x"}], "gemini-2.5-flash", 5) == "Το μοντέλο επέστρεψε κενή απάντηση."
