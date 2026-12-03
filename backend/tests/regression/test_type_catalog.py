"""The type catalogue (datatypes.py) is the single source: every table derived from it agrees, every type
the scanner can produce is catalogued, and every scanner type has test vectors that it really detects."""

from dlp import datatypes
from dlp import intelligence
from dlp import policy
from dlp import detectors, scanner
from regression.type_vectors import FOUND, NOT_FOUND
from security.helpers import each

SCANNER_TYPES = {t.key for t in datatypes.TYPES if t.source == "scanner"}


def test_every_detector_type_is_catalogued():
    """Expected: no detector produces a type that has no rule, label or category"""
    assert {d["type"] for d in detectors.DETECTORS} <= SCANNER_TYPES


def test_derived_tables_cover_every_type():
    keys = set(datatypes.BY_KEY)
    assert set(policy.POLICY_RULES) == set(policy.CATEGORY_LABELS) == keys
    assert {t for row in policy.POLICY_TABLE for t in row["types"]} == keys
    assert set(intelligence.TYPE_TO_CATEGORY) | intelligence.THREAT_TYPES == keys


def test_evasion_signals_are_counted_as_threats():
    """Hidden characters and uninspectable files used to fall outside every dashboard category.
    Expected: THREAT"""
    for t in ("OBFUSCATED_TEXT", "UNINSPECTABLE_FILE", "PROMPT_INJECTION", "UNAPPROVED_AI_TOOL"):
        assert intelligence.categorize_findings([{"type": t, "count": 1}])["primary_category"] == "THREAT"


def test_every_scanner_type_has_vectors():
    """A new type cannot be added without test vectors. Expected: FOUND has a key per scanner type"""
    assert set(FOUND) == SCANNER_TYPES
    assert set(NOT_FOUND) <= SCANNER_TYPES


def test_vector_is_found():
    def check(dtype, text):
        assert dtype in {f["type"] for f in scanner.scan_prompt(text)["findings"]}
    each([(t, x) for t, xs in FOUND.items() for x in xs], check)


def test_near_miss_is_not_found():
    def check(dtype, text):
        assert dtype not in {f["type"] for f in scanner.scan_prompt(text)["findings"]}
    each([(t, x) for t, xs in NOT_FOUND.items() for x in xs], check)


def test_policy_version_follows_the_rules():
    """Expected: the version is a content hash: same rules -> same version, any change -> new version"""
    version = policy.policy_fingerprint(policy.POLICY_RULES)
    assert policy.policy_fingerprint(dict(policy.POLICY_RULES)) == version
    assert policy.policy_fingerprint({**policy.POLICY_RULES, "EMAIL": "BLOCK"}) != version
