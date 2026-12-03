"""ledger.py without a database: entry hashing and keyed pseudonyms."""
from datetime import UTC, datetime

from observability import ledger

AT = datetime(2026, 12, 1, 10, 0, 0, 123456, tzinfo=UTC)


def test_hash_depends_on_every_field_and_on_the_previous_entry():
    base = ledger.entry_hash(ledger.GENESIS, AT, "account", "ROLE", "p:1", "p:2")
    for changed in (ledger.entry_hash("1" * 64, AT, "account", "ROLE", "p:1", "p:2"),
                    ledger.entry_hash(ledger.GENESIS, AT.replace(microsecond=1), "account", "ROLE", "p:1", "p:2"),
                    ledger.entry_hash(ledger.GENESIS, AT, "policy", "ROLE", "p:1", "p:2"),
                    ledger.entry_hash(ledger.GENESIS, AT, "account", "DELETE", "p:1", "p:2"),
                    ledger.entry_hash(ledger.GENESIS, AT, "account", "ROLE", "p:9", "p:2"),
                    ledger.entry_hash(ledger.GENESIS, AT, "account", "ROLE", "p:1", "p:9")):
        assert changed != base
    assert ledger.entry_hash(ledger.GENESIS, AT, "account", "ROLE", "p:1", "p:2") == base     # deterministic


def test_people_are_pseudonymised_and_ids_kept():
    """Expected: an e-mail becomes a stable keyed pseudonym (case-insensitive) that does not contain it;
    non-personal ids (install uid, incident) stay readable"""
    a = ledger.ref("Maria@Company.gr")
    assert a.startswith("p:") and "maria" not in a and a == ledger.ref("maria@company.gr")
    assert a != ledger.ref("nikos@company.gr")
    assert ledger.ref("incident:42") == "incident:42" and ledger.ref("system") == "system"


def test_pseudonym_needs_the_key(monkeypatch):
    """Without the server key nobody can map an address to its pseudonym (a plain hash could be guessed).
    Expected: another key gives another pseudonym"""
    first = ledger.ref("maria@company.gr")
    monkeypatch.setenv("DATA_ENCRYPTION_KEY", "another-test-key-0123456789-0123456789")
    assert ledger.ref("maria@company.gr") != first


def test_signing_key_format_is_checked_at_start_up():
    import base64

    from core import config_check
    base = {"POSTGRES_PASSWORD": "Xk3vR9pLm2QwT7zN8bYc4HdJ6sF1aE5u", "DATA_ENCRYPTION_KEY": "Pq7wR2nX9vL4mK8tY3bZ6cH1dJ5sF0aG"}
    assert not config_check.validate_environment({**base, "SIGNING_KEY": base64.b64encode(b"k" * 32).decode()})
    assert config_check.validate_environment({**base, "SIGNING_KEY": "not-a-key"})
