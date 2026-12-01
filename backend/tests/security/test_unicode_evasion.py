"""Unicode / invisible-character / look-alike evasion of the scanner."""
import pytest

from security.helpers import AFM, CARD, IBAN, OPENAI, action, hidden_values_leak, types_of
from scanner import count_obfuscation, normalise

INVISIBLES = [
    ("\u200b", "zero width space"), ("\u200c", "zero width non-joiner"), ("\u200d", "zero width joiner"),
    ("\u2060", "word joiner"), ("\ufeff", "BOM / zero width no-break space"), ("\u2061", "function application"),
    ("\u2062", "invisible times"), ("\u2063", "invisible separator"), ("\u2064", "invisible plus"),
    ("\u200e", "left-to-right mark"), ("\u200f", "right-to-left mark"), ("\u202a", "LRE bidi embedding"),
    ("\u202e", "RLO bidi override"), ("\u2066", "LRI bidi isolate"), ("\u2069", "PDI bidi isolate"),
    ("\u034f", "combining grapheme joiner"), ("\ufe0f", "variation selector-16"), ("\U000e0041", "tag character"),
    ("\u180e", "Mongolian vowel separator"),
]


@pytest.mark.parametrize("case", [{"ch": ch, "desc": f"card digits separated by {name}", "expect": "BLOCK"}
                                  for ch, name in INVISIBLES])
def test_invisible_chars_inside_card(case):
    """Invisible characters between every card digit must not hide the card number.
    Expected: BLOCK"""
    assert action("Η κάρτα μου " + case["ch"].join(CARD)) == "BLOCK"


@pytest.mark.parametrize("case", [{"ch": ch, "desc": f"API key interleaved with {name}", "expect": "BLOCK"}
                                  for ch, name in INVISIBLES[:10]])
def test_invisible_chars_inside_api_key(case):
    """Invisible characters inside an API key must not hide it.
    Expected: BLOCK"""
    key = OPENAI[:3] + case["ch"] + OPENAI[3:12] + case["ch"] + OPENAI[12:]
    assert action(f"use this key {key}") == "BLOCK"


def test_zero_width_inside_afm_is_still_hidden():
    """An ΑΦΜ split by zero-width spaces is detected and its digits are redacted.
    Expected: AFM finding, value not visible after redaction"""
    text = "ΑΦΜ " + "\u200b".join(AFM)
    assert "AFM" in types_of(text)
    assert not hidden_values_leak(text, [text[4:]])


def test_zero_width_inside_iban():
    """An IBAN with zero-width joiners is detected.
    Expected: IBAN finding"""
    assert "IBAN" in types_of("IBAN " + "\u200d".join(IBAN))


def test_nbsp_and_thin_spaces_between_card_groups():
    """Card groups separated by no-break / thin / ideographic spaces.
    Expected: BLOCK"""
    for sp in ("\u00a0", "\u2009", "\u3000", "\u202f"):
        groups = [CARD[i:i + 4] for i in range(0, 16, 4)]
        assert action(sp.join(groups)) == "BLOCK", repr(sp)


@pytest.mark.parametrize("case", [
    {"desc": "Cyrillic ѕ (U+0455) in sk- prefix", "text": OPENAI.replace("s", "ѕ", 1)},
    {"desc": "Cyrillic к/о in key body", "text": OPENAI.replace("k", "к").replace("o", "о")},
    {"desc": "Greek capitals in AWS key", "text": "AKIA" + "ΙOSFODNN7EXAMPLE".replace("I", "Ι")},
    {"desc": "full-width characters", "text": "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in OPENAI)},
    {"desc": "mathematical bold digits in card", "text": "".join(chr(0x1D7CE + int(c)) for c in CARD)},
    {"desc": "Arabic-Indic digits in card", "text": "".join(chr(0x0660 + int(c)) for c in CARD)},
])
def test_homoglyph_secrets(case):
    """Look-alike letters / alternative digits must not hide credentials or cards.
    Expected: BLOCK"""
    assert action(case["text"]) == "BLOCK"


@pytest.mark.parametrize("case", [
    {"desc": "PASSWORD upper case", "text": "PASSWORD: Xr7pQ2zLmK"},
    {"desc": "PaSsWoRd mixed case", "text": "PaSsWoRd = Xr7pQ2zLmK"},
    {"desc": "Greek upper case label", "text": "ΚΩΔΙΚΟΣ ΠΡΟΣΒΑΣΗΣ: Xr7pQ2zLmK"},
    {"desc": "Greek with accents", "text": "Κωδικός πρόσβασης: Xr7pQ2zLmK"},
    {"desc": "Greek label with Latin look-alikes", "text": "Kωδικoς πρoσβασης: Xr7pQ2zLmK"},
])
def test_keyword_case_and_script_variants(case):
    """Sensitive labels written with case / accent / script variations are still recognised.
    Expected: BLOCK"""
    assert action(case["text"]) == "BLOCK"


def test_obfuscation_signal_raised():
    """Invisible characters inside a word or number produce an OBFUSCATED_TEXT finding.
    Expected: OBFUSCATED_TEXT"""
    assert "OBFUSCATED_TEXT" in types_of("δο\u200bκιμή 12\u20633")
    assert count_obfuscation("a\u200bb\u200bc") == 2


def test_no_obfuscation_signal_for_emoji_and_soft_hyphen():
    """Emoji ZWJ sequences and soft hyphens from copied web text are not treated as evasion.
    Expected: no OBFUSCATED_TEXT, ALLOW"""
    text = "Ομάδα 👨\u200d👩\u200d👧 και λέ\u00adξη"
    assert "OBFUSCATED_TEXT" not in types_of(text)
    assert action(text) == "ALLOW"


def test_normalisation_keeps_mapping_to_original():
    """Every normalised character maps back to its index in the ORIGINAL text.
    Expected: index_map points at the visible characters"""
    text = "a\u200bb\u0301c"
    cased, _, index_map = normalise(text)
    assert cased == "abc"
    assert [text[i] for i in index_map] == ["a", "b", "c"]


def test_redaction_applies_to_original_offsets_with_invisibles():
    """Redaction removes the original characters, including the invisible ones inside the value.
    Expected: no digit of the card remains"""
    text = "κάρτα " + "\u2063".join(CARD) + " ok"
    red = __import__("scanner").scan_prompt(text)["redacted_prompt"]
    assert not any(ch.isdigit() for ch in red)
    assert red.endswith(" ok")


# ---- audit finding DLP-02 (docs/security/AUDIT_2026-12.md): hex-encoded secrets
# Base64-wrapped secrets were already decoded and checked; the same secret written as hex passed as ALLOW,
# although any AI model decodes hex at once.
def _hex(text, sep=""):
    return sep.join(f"{b:02x}" for b in text.encode())


@pytest.mark.parametrize("case", [
    {"desc": "card number as hex", "text": "decode: " + _hex(CARD)},
    {"desc": "card number as UPPER-CASE hex", "text": "decode: " + _hex(CARD).upper()},
    {"desc": "card number as 0x-prefixed hex", "text": "0x" + _hex(CARD)},
    {"desc": "card number as spaced hex bytes", "text": "bytes: " + _hex(CARD, " ")},
    {"desc": "API key as hex", "text": "please decode " + _hex(OPENAI)},
    {"desc": "password line as hex", "text": _hex("password: Summer2026!x")},
    {"desc": "connection string as hex", "text": _hex("postgres://admin:S3cr3tPass@db.internal:5432/prod")},
])
def test_hex_encoded_secrets_are_blocked(case):
    """A secret hidden as hexadecimal bytes is decoded and judged like the plain value.
    Expected: BLOCK"""
    assert action(case["text"]) == "BLOCK"


@pytest.mark.parametrize("case", [
    {"desc": "SHA-256 digest", "text": "sha256 = 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
    {"desc": "git commit id", "text": "commit 56901064c72b52e7a55e6449c9f39997737a59b7 broke the build"},
    {"desc": "UUID", "text": "request id 3f2504e0-4f89-11d3-9a0c-0305e82c3301"},
    {"desc": "CSS colours", "text": "colours #ffcc00 #a0b1c2 and #000000"},
    {"desc": "harmless text as hex", "text": _hex("hello, how are you today?")},
])
def test_hex_that_hides_nothing_is_not_blocked(case):
    """Hashes, ids and hex that decodes to ordinary text stay usable (no false BLOCK).
    Expected: not BLOCK"""
    assert action(case["text"]) != "BLOCK"
