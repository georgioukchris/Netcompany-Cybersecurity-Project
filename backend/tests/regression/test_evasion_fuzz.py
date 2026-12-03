"""Evasion fuzzer with a ratchet: for every (type, mutation) the detection rate may never drop.

The rates live in data/evasion_baseline.json. When the scanner gets better the test tells you to
raise the baseline:  UPDATE_EVASION_BASELINE=1 pytest tests/regression/test_evasion_fuzz.py
Lowering a rate is a loosening of a check and needs review like any other.
"""
from __future__ import annotations

import json
import os
import random
from pathlib import Path

import pytest

from dlp import scanner
from regression.evasion_fuzz import MUTATIONS
from regression.type_vectors import FOUND

BASELINE = Path(__file__).parent / "data" / "evasion_baseline.json"
SEEDS = range(8)
# Swapping the case of a secret produces a different (invalid) secret, not a hidden one.
CASE_SENSITIVE = {"API_SECRET", "PRIVATE_KEY", "CONNECTION_STRING", "PASSWORD", "BIC_SWIFT", "PASSPORT",
                  "ID_CARD", "PERSONAL_NUMBER", "SOURCE_CODE"}
# Types that ARE the obfuscation, or whose vectors carry no value run to mutate.
SKIP_TYPES = {"OBFUSCATED_TEXT"}


def _caught(text: str, data_type: str, mutation: str) -> bool:
    found = {f["type"] for f in scanner.scan_prompt(text)["findings"]}
    if data_type in found:
        return True
    # Invisible characters are reported on their own, and that finding blocks (datatypes floor).
    return mutation == "zero_width" and "OBFUSCATED_TEXT" in found


def measure() -> dict[str, float]:
    rates: dict[str, float] = {}
    for data_type, vectors in sorted(FOUND.items()):
        if data_type in SKIP_TYPES:
            continue
        for name, mutate in MUTATIONS.items():
            if name == "upper_lower" and data_type in CASE_SENSITIVE:
                continue
            tried = hit = 0
            for seed in SEEDS:
                rng = random.Random(f"{data_type}:{name}:{seed}")
                for vector in vectors:
                    mutated = mutate(vector, rng)
                    if mutated == vector:
                        continue
                    tried += 1
                    hit += _caught(mutated, data_type, name)
            if tried:
                rates[f"{data_type}/{name}"] = round(hit / tried, 3)
    return rates


@pytest.fixture(scope="module")
def rates() -> dict[str, float]:
    return measure()


def test_mutations_are_deterministic():
    assert measure() == measure()


def test_detection_never_regresses(rates):
    if os.environ.get("UPDATE_EVASION_BASELINE") == "1":
        BASELINE.write_text(json.dumps(rates, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    dropped = {k: (v, rates.get(k)) for k, v in baseline.items() if rates.get(k, 0.0) < v}
    assert not dropped, f"evasion detection dropped (baseline, now): {dropped}"
    improved = {k: (baseline.get(k), v) for k, v in rates.items() if v > baseline.get(k, -1)}
    assert not improved, ("detection improved, raise the baseline with UPDATE_EVASION_BASELINE=1: "
                          f"{improved}")


def test_homoglyph_injection_and_email_are_caught(rates):
    # Fixed gaps: look-alike letters must not hide an instruction override or an e-mail.
    assert rates["PROMPT_INJECTION/homoglyphs"] == 1.0
    assert rates["EMAIL/homoglyphs"] == 1.0


def test_invisible_characters_always_caught(rates):
    zero = {k: v for k, v in rates.items() if k.endswith("/zero_width")}
    assert zero and all(v == 1.0 for v in zero.values()), zero
