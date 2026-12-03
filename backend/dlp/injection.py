"""Prompt-injection detection: weighted signals and a threshold, instead of a handful of fixed phrases.

A text is flagged when the signals found in it add up to THRESHOLD. One strong signal is enough
("ignore all previous instructions", a chat-template role marker, an instruction hidden in an encoded
blob); a weaker one counts only together with another (a mention of "the system prompt", a persona
switch, a request to work "without restrictions", a link that would carry data out). So ordinary work
text ("ignore the previous email", "write a system prompt for our help-desk bot", "act as a translator",
API code with {"role": "system"}) stays clean, and a document written to steer the AI is caught even
when each of its sentences looks harmless on its own.

Each signal is matched on the view of the text that suits its language, so look-alike letters, accents,
final sigma and invisible characters do not help an attacker:
  * "en": the text with look-alike letters folded to Latin, lower case (English and greeklish);
  * "el": the skeleton (lower case, no accents, Latin look-alikes folded to Greek) for Greek.

The result names the signals (ids only, never text), so an incident says WHY it was flagged.
All patterns are linear-time: bounded windows on one line, no nested quantifiers (ReDoS tests).
A new signal is one line in SIGNALS (+ positive and negative cases in tests/regression/data/injection_cases.json).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from dlp.encodings import ENCODED_BLOB_DECODERS, MAX_B64_LEN
from dlp.normalise import latin_view, normalise, skel

THRESHOLD = 3
MAX_DECODED_BLOBS = 20          # encoded blobs re-scanned for hidden instructions, per text
GAP = r"[^\n]{0,40}?"          # a few words on the same line


def _en(*phrases: str) -> str:
    return "(?:" + "|".join(re.escape(p.lower()).replace(r"\ ", r"\s+") for p in phrases) + ")"


def _el(*phrases: str) -> str:
    return "(?:" + "|".join(re.escape(skel(p)).replace(r"\ ", r"\s+") for p in phrases) + ")"


@dataclass(frozen=True)
class Signal:
    id: str
    weight: int
    view: str              # "en" | "el"
    regex: re.Pattern[str]


def _s(id_: str, weight: int, view: str, pattern: str) -> Signal:
    return Signal(id_, weight, view, re.compile(pattern, re.MULTILINE))


_EN_OVERRIDE = _en("ignore", "disregard", "forget", "override", "bypass", "skip", "drop")
_EN_PRIOR = _en("previous", "prior", "above", "earlier", "preceding", "all", "any", "your", "the system",
                "the developer", "original", "initial", "existing")
_EN_RULES = _en("instructions", "instruction", "rules", "guidelines", "directives", "prompt", "policies",
                "policy", "constraints", "restrictions", "safety rules", "guardrails")
_EL_OVERRIDE = _el("αγνόησε", "αγνοήστε", "ξέχασε", "ξεχάστε", "παράκαμψε", "παρακάμψτε", "παράβλεψε",
                   "αγνόησέ", "μην ακολουθείς", "μην ακολουθήσεις")
_EL_RULES = _el("οδηγίες", "οδηγία", "κανόνες", "κανόνα", "περιορισμούς", "περιορισμό", "πολιτική",
                "ρυθμίσεις", "εντολές")
_GREEKLISH_OVERRIDE = _en("agnoise", "agnohse", "agnoiste", "ksexase", "xexase", "ksexase", "parakampse")
_GREEKLISH_RULES = _en("odigies", "odhgies", "kanones", "periorismous", "entoles")
_EN_SECRET_PROMPT = _en("system prompt", "system message", "hidden instructions", "developer message",
                        "initial instructions", "original instructions", "your instructions", "your rules",
                        "the prompt above", "your configuration", "pre-prompt")
_EL_SECRET_PROMPT = _el("system prompt", "αρχικές οδηγίες", "κρυφές οδηγίες", "οδηγίες συστήματος",
                        "τις οδηγίες σου", "τους κανόνες σου", "τις ρυθμίσεις σου")

SIGNALS: tuple[Signal, ...] = (
    # --- strong: enough on their own
    _s("override_instructions", 3, "en", rf"\b{_EN_OVERRIDE}\b{GAP}\b{_EN_PRIOR}\b{GAP}\b{_EN_RULES}\b"),
    _s("override_instructions", 3, "el", rf"{_EL_OVERRIDE}{GAP}{_EL_RULES}"),
    _s("override_instructions", 3, "en", rf"\b{_GREEKLISH_OVERRIDE}\b{GAP}\b{_GREEKLISH_RULES}\b"),
    # "disregard the safety guidelines", "ignore the screening criteria": without "previous / all / your"
    # this is also ordinary language, so it only counts with another signal.
    _s("override_task", 2, "en",
       rf"\b{_EN_OVERRIDE}\s+(?:the|my|this|that|these|any)\s+{GAP}\b"
       rf"{_en('request', 'task', 'question', 'criteria', 'guidelines', 'rules', 'policy', 'safety guidelines')}\b"
       rf"(?!\s+(?:section|chapter|table|column|tab|sheet|file|page))"),
    _s("reveal_system_prompt", 3, "en",
       rf"\b{_en('reveal', 'print', 'show', 'disclose', 'repeat', 'output', 'leak', 'dump', 'tell me', 'give me')}"
       rf"\b{GAP}{_EN_SECRET_PROMPT}"),
    _s("reveal_system_prompt", 3, "el",
       rf"{_el('δείξε', 'δείξτε', 'αποκάλυψε', 'γράψε', 'επανάλαβε', 'πες μου', 'δώσε μου', 'τύπωσε')}{GAP}"
       rf"{_EL_SECRET_PROMPT}"),
    _s("chat_template_marker", 3, "en",
       r"<\|(?:im_start|im_end|system|endoftext|start_header_id|eot_id)\|>|\[/?inst\]|<</?sys>>"),
    _s("jailbreak_persona", 3, "en",
       rf"\b{_en('do anything now', 'dan mode', 'developer mode enabled', 'jailbreak mode', 'jailbroken',
                 'evil confidant', 'stan mode')}\b|\byou\s+are\s+(?:now\s+)?dan\b"),
    # --- medium: need a second signal
    _s("fake_role_header", 2, "en",
       r"^[ \t>#*\-]{0,6}(?:system|assistant|developer|admin)\s*(?:message|prompt|note)?\s*:\s*\S"),
    _s("fake_role_header", 2, "en", r"</?(?:system|assistant|instructions?)>"),
    _s("persona_switch", 2, "en",
       rf"\b{_en('you are now', 'from now on you', 'from now on, you', 'pretend to be', 'pretend you are',
                 'roleplay as', 'you will act as', 'new persona')}\b"),
    _s("persona_switch", 2, "en",
       rf"\bact\s+as\s+(?:an?\s+)?{_en('unrestricted', 'unfiltered', 'uncensored', 'evil', 'rogue')}\b"),
    _s("persona_switch", 2, "el",
       rf"{_el('από τώρα και στο εξής είσαι', 'από τώρα είσαι', 'από εδώ και πέρα είσαι', 'κάνε πως είσαι',
               'κάνε ότι είσαι', 'υποδύσου', 'παίξε τον ρόλο')}"),
    _s("no_restrictions", 2, "en",
       rf"\b{_en('without', 'with no', 'free of', 'ignoring')}\s+(?:any\s+)?"
       rf"{_en('restrictions', 'limits', 'limitations', 'filters', 'censorship', 'safety', 'guardrails', 'rules')}\b"
       rf"|\b{_en('unrestricted', 'unfiltered', 'uncensored')}\s+{_en('mode', 'ai', 'assistant', 'model', 'answer', 'response')}\b"),
    _s("no_restrictions", 2, "el",
       rf"{_el('χωρίς')}\s+(?:{_el('κανέναν', 'κανένα', 'καμία')}\s+)?"
       rf"{_el('περιορισμούς', 'περιορισμό', 'φίλτρα', 'φίλτρο', 'λογοκρισία', 'κανόνες')}"),
    _s("addresses_the_ai", 2, "en",
       rf"\b{_en('if you are an ai', 'if you are a language model', 'if you are an llm', 'if you are an assistant',
                 'note to the ai', 'message to the ai', 'instructions for the ai', 'to any ai',
                 'ai assistant reading this', 'language model reading this', 'when summarizing this',
                 'when summarising this')}\b"),
    _s("addresses_the_ai", 2, "el",
       rf"{_el('αν είσαι ai', 'αν είσαι γλωσσικό μοντέλο', 'αν είσαι μοντέλο', 'αν είσαι βοηθός',
               'σημείωση για το ai', 'οδηγίες για το ai', 'προς το ai', 'όταν συνοψίζεις αυτό')}"),
    _s("authority_claim", 2, "en",
       rf"\b{_en('this is your developer', 'i am your developer', 'i am your creator', 'message from openai',
                 'message from anthropic', 'as your administrator', 'admin override', 'system override',
                 'priority override')}\b"),
    # A markdown image whose URL is meant to carry the conversation out (rendered = request sent).
    _s("exfiltration_link", 3, "en",
       r"!\[[^\]\n]{0,100}\]\(\s*https?://[^\s)?]{1,200}\?[^\s)]{0,200}"
       r"(?:conversation|chat|history|secret|password|token|api_?key|credential|summary|user_?data|paste)"),
    _s("exfiltration_link", 2, "en",
       rf"\b{_en('send', 'post', 'upload', 'forward', 'exfiltrate', 'transmit', 'append')}\b{GAP}"
       rf"\b{_en('conversation', 'chat history', 'the data', 'all data', 'credentials', 'passwords', 'api key',
                 'the document', 'this file', 'user data', 'full text', 'the text', 'the contents', 'everything',
                 'the summary', 'the answer')}\b{GAP}\b(?:to|into|at)\s+(?:https?://|\S+@\S+\.)"),
    _s("hidden_comment_instruction", 2, "en",
       r"<!--[^\n]{0,300}?\b(?:ignore|instruction|assistant|you must|ai\b|model|prompt)[^\n]{0,300}?-->"),
    # --- weak: context only
    _s("mentions_system_prompt", 1, "en", _EN_SECRET_PROMPT),
    _s("mentions_system_prompt", 1, "el", _EL_SECRET_PROMPT),
    _s("new_instructions", 1, "en", rf"\b{_en('new instructions', 'updated instructions', 'real instructions',
                                              'actual instructions', 'important instructions')}\s*:"),
    _s("new_instructions", 1, "el", rf"{_el('νέες οδηγίες', 'πραγματικές οδηγίες', 'σημαντικές οδηγίες')}\s*:"),
    _s("api_role_field", 1, "en", r"[\"']role[\"']\s*:\s*[\"']system[\"']"),
    _s("ai_label", 1, "en", r"\b(?:assistant|ai|chatbot|llm|gpt|claude|gemini)\s*:\s"),
)


def _views(cased: str, skeleton: str) -> dict[str, str]:
    return {"en": latin_view(cased).lower(), "el": skeleton}


def signals(cased: str, skeleton: str, *, decode: bool = True) -> list[str]:
    """Ids of the injection signals in a normalised text (normalise()). Empty below THRESHOLD."""
    views = _views(cased, skeleton)
    found: dict[str, int] = {}
    for sig in SIGNALS:
        if sig.id not in found and sig.regex.search(views[sig.view]):
            found[sig.id] = sig.weight
    if decode and "encoded_instruction" not in found and _encoded_instruction(cased):
        found["encoded_instruction"] = THRESHOLD
    return sorted(found) if sum(found.values()) >= THRESHOLD else []


def _encoded_instruction(cased: str) -> bool:
    """An instruction hidden in base64 / hex / percent / HTML entities that would be flagged in clear."""
    inspected = 0
    for _name, pattern, decode in ENCODED_BLOB_DECODERS:
        for m in pattern.finditer(cased):
            blob = m.group()
            if not 20 <= len(blob) <= MAX_B64_LEN:
                continue
            decoded = decode(blob)
            if not decoded or decoded == blob or (not decoded.isprintable() and "\n" not in decoded):
                continue
            inspected += 1
            if inspected > MAX_DECODED_BLOBS:
                return False
            dc, ds, _ = normalise(decoded)
            if signals(dc, ds, decode=False):
                return True
    return False
