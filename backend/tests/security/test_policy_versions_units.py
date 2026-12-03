"""policy_versions.effective() when the database is down: no wait per scan, last versions kept."""
from contextlib import contextmanager

from dlp import policy_versions
from dlp.policy import POLICY_RULES


class _Rows:
    def __init__(self, rows):
        self.rows = rows

    def fetchall(self):
        return self.rows


def _db(rows=None, fail=False, calls=None):
    @contextmanager
    def get_connection():
        calls.append(1)
        if fail:
            raise OSError("database down")

        class Conn:
            def execute(self, *_a, **_k):
                return _Rows(rows)
        yield Conn()
    return get_connection


ACTIVE = {"id": 7, "state": "active", "rules": {"EMAIL": "BLOCK"}, "team_overrides": {}, "canary_teams": [],
          "fingerprint": "abc"}


def test_database_down_is_tried_once_per_cache_period(monkeypatch):
    calls: list[int] = []
    policy_versions.invalidate()
    monkeypatch.setattr(policy_versions, "_cache", {"at": -1e9, "active": None, "canary": None, "failed": False})
    monkeypatch.setattr(policy_versions, "get_connection", _db(fail=True, calls=calls))
    for _ in range(5):
        rules, label = policy_versions.effective("sales")
        assert rules == POLICY_RULES and label.startswith("default-")
    assert len(calls) == 1


def test_last_versions_are_kept_while_the_database_is_down(monkeypatch):
    calls: list[int] = []
    monkeypatch.setattr(policy_versions, "_cache", {"at": -1e9, "active": None, "canary": None, "failed": False})
    monkeypatch.setattr(policy_versions, "get_connection", _db(rows=[ACTIVE], calls=calls))
    assert policy_versions.effective()[1] == "v7-abc"
    policy_versions.invalidate()
    monkeypatch.setattr(policy_versions, "get_connection", _db(fail=True, calls=calls))
    rules, label = policy_versions.effective()
    assert label == "v7-abc" and rules["EMAIL"] == "BLOCK"      # not silently back to the defaults
