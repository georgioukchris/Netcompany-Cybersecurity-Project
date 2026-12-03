"""Automatic evidence for the Compliance Center (compliance/collectors.py), as an auditor would read it:
every control that names a collector has one; each snapshot is facts and counts about NexGuard itself,
stamped with time and version, and never carries personal data (no e-mail, no prompt, no value)."""
import json
import re

import pytest

from compliance import collectors, registry
from core import database
from dlp import policy_versions
from observability import ledger

EMAIL = re.compile(r"[\w.+-]+@[A-Za-z][\w-]*\.[A-Za-z]{2,}")      # "flask@3.1.3" (a purl) is not an address


@pytest.fixture
def offline(monkeypatch):
    """The database-backed facts, as a running installation would report them."""
    monkeypatch.setattr(policy_versions, "effective", lambda team: ({"IBAN": "REDACT", "CREDIT_CARD": "BLOCK",
                                                                       "HEALTH": "WARN", "EMAIL": "ALLOW"}, "v3"))
    monkeypatch.setattr(database, "incident_stats", lambda: {"open": 4, "resolved": 31, "mttr_hours": 5.5,
                                                             "top_user": "maria@corp.gr", "providers": ["chatgpt"]})

    class Conn:
        def __enter__(self): return self
        def __exit__(self, *a): return False
    monkeypatch.setattr(database, "get_connection", lambda: Conn())
    monkeypatch.setattr(ledger, "verify", lambda conn: {"ok": True, "entries": 812, "head": "ab12", "first_bad_seq": None,
                                                         "problem": None, "unsigned_checkpoints": 0, "detail": "x@y.gr"})
    monkeypatch.setenv("DATA_ENCRYPTION_KEY", "k" * 44)
    monkeypatch.delenv("DATA_ENCRYPTION_KEY_OLD", raising=False)


def test_every_control_collector_exists():
    named = {c["collector"] for c in registry.load().controls.values() if c.get("collector")}
    assert named and named <= set(collectors.COLLECTORS)


def test_each_snapshot_is_stamped_and_free_of_personal_data(offline):
    for name in collectors.COLLECTORS:
        snap = collectors.collect(name)
        assert snap["collector"] == name and snap["collected_at"] and snap["nexguard_version"], name
        assert not EMAIL.search(json.dumps(snap, ensure_ascii=False)), name          # counts and facts only


def test_snapshots_say_what_an_auditor_needs(offline):
    assert collectors.collect("dlp_policy")["data"]["rules_by_action"] == {"REDACT": 1, "BLOCK": 1, "WARN": 1, "ALLOW": 1}
    assert collectors.collect("pseudonymization")["data"]["types_pseudonymized"] == ["IBAN"]
    assert collectors.collect("encryption")["data"] == {"algorithm": "AES-256-GCM", "key_configured": True,
                                                        "key_rotation_pending": False}
    assert collectors.collect("ledger")["data"]["entries"] == 812
    assert collectors.collect("incidents")["data"] == {"open": 4, "resolved": 31, "mttr_hours": 5.5}
    sbom = collectors.collect("sbom")["data"]
    assert sbom["bomFormat"] == "CycloneDX" and all(c["purl"].startswith("pkg:pypi/") for c in sbom["components"])
    with pytest.raises(KeyError):
        collectors.collect("screenshots_of_employees")
