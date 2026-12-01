"""Evasion mutations for the detection fuzzer (test_evasion_fuzz.py). Deterministic (seeded), no
dependency. Each mutation rewrites a FOUND test vector (type_vectors.py) the way someone hiding data
would; the scanner must still find the type.

Mutations only touch the sensitive value, never the whole text, so the label that some types need
(e.g. "ΑΜΚΑ") stays readable to a human: what a person can still read, the scanner must still catch.
"""
from __future__ import annotations

import random
import re

ZERO_WIDTH = ["\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"]
# Latin letter -> look-alike from another script (the scanner folds these back)
HOMOGLYPHS = {"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "x": "х",
              "A": "Α", "B": "Β", "E": "Ε", "K": "Κ", "M": "Μ", "O": "Ο", "T": "Τ"}
FULLWIDTH = {str(d): chr(0xFF10 + d) for d in range(10)}
VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-/@:+]{5,}")      # the "value-looking" run(s) of a vector


def _value_spans(text: str) -> list[tuple[int, int]]:
    return [m.span() for m in VALUE.finditer(text)]


def _on_values(text: str, change) -> str:
    out, last = [], 0
    for start, end in _value_spans(text):
        out += [text[last:start], change(text[start:end])]
        last = end
    return "".join([*out, text[last:]])


def zero_width(text: str, rng: random.Random) -> str:
    """Invisible characters inside the value (caught as the type, or as OBFUSCATED_TEXT)."""
    def change(v: str) -> str:
        cut = rng.randrange(1, len(v))
        return v[:cut] + rng.choice(ZERO_WIDTH) + v[cut:]
    return _on_values(text, change)


def homoglyphs(text: str, rng: random.Random) -> str:
    return _on_values(text, lambda v: "".join(HOMOGLYPHS.get(c, c) if rng.random() < 0.5 else c for c in v))


def fullwidth_digits(text: str, rng: random.Random) -> str:
    return _on_values(text, lambda v: "".join(FULLWIDTH.get(c, c) for c in v))


def digit_separators(text: str, rng: random.Random) -> str:
    """Numbers written with a separator between every digit ("0 9 4 0 1 4 2 0 1")."""
    sep = rng.choice([" ", ".", "-"])
    return _on_values(text, lambda v: sep.join(v) if v.isdigit() else v)


def line_split(text: str, rng: random.Random) -> str:
    """The value broken over two lines (pasted from a narrow column)."""
    def change(v: str) -> str:
        cut = len(v) // 2
        return v[:cut] + "\n" + v[cut:]
    return _on_values(text, change)


def upper_lower(text: str, rng: random.Random) -> str:
    return _on_values(text, lambda v: v.swapcase())


MUTATIONS = {"zero_width": zero_width, "homoglyphs": homoglyphs, "fullwidth_digits": fullwidth_digits,
             "digit_separators": digit_separators, "line_split": line_split, "upper_lower": upper_lower}
