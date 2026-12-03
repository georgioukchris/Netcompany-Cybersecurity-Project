"""Regex / scanner performance: the API must not be exhaustible by CPU with valid-size input."""
import string
import time

import pytest

from dlp import scanner
from dlp.scanner import scan_prompt
from security.helpers import each

NORMAL = "Καλημέρα, θα ήθελα ένα email για τη συνάντηση της Τρίτης με τον πελάτη. "


def timed(text):
    t0 = time.perf_counter()
    scan_prompt(text)
    return time.perf_counter() - t0


def test_20k_ordinary_text_under_one_second():
    """20,000 characters of ordinary Greek text are scanned in under 1 second (was 82 s).
    Expected: < 1.0 s"""
    assert timed((NORMAL * 400)[:20000]) < 1.0


ADVERSARIAL = [*string.digits[:3], "a", "!", "_", "`", "{", "1,", "1/", "1 ", "a.", "a@", "x:", "Aa1!", "sk-",
              "AKIA", "eyJ", "server=a;", "λ ", "διάγνωση ", "1\u2063", "\u200b", "a\"+\""]


def test_adversarial_shapes_under_one_second():
    """Worst-case repeated patterns (former catastrophic-backtracking triggers) stay linear.
    Expected: < 1.0 s"""
    def check(case):
        u = case["unit"]
        assert timed((u * (20000 // len(u) + 1))[:20000]) < 1.0
    each([{"unit": u, "desc": f"20k chars of {u!r}"} for u in ADVERSARIAL], check)


def test_100k_text_is_linear():
    """100,000 characters (the per-file text ceiling) are scanned in under 5 seconds.
    Expected: < 5.0 s"""
    assert timed((NORMAL * 2000)[:100000]) < 5.0


def test_scan_hard_ceiling():
    """The scanner refuses input beyond its hard ceiling instead of spending unbounded CPU.
    Expected: ScanInputTooLarge"""
    with pytest.raises(scanner.ScanInputTooLarge):
        scan_prompt("a" * (scanner.MAX_SCAN_CHARS + 1))
