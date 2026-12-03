"""auth.py without a database: the real password hashing (never faked here), the bounded
sign-in rate limiter, and outgoing mail (SMTP faked)."""
from typing import ClassVar

import pytest

from identity import auth
from security.helpers import each

PASSWORD = "Unit-Test-Passw0rd!!"


@pytest.fixture(scope="module")
def stored():
    return auth.hash_password(PASSWORD)


@pytest.mark.parametrize("case", [
    {"password": PASSWORD, "ok": True, "desc": "right password"},
    {"password": PASSWORD + "x", "ok": False, "desc": "wrong password"},
    {"password": "", "ok": False, "desc": "empty password"},
])
def test_verify_password(stored, case):
    assert auth.verify_password(case["password"], stored) is case["ok"]


def test_malformed_or_missing_hash_never_matches():
    """No account (None), a damaged or foreign hash: always False, never an exception.
    Expected: False"""
    def check(bad):
        assert auth.verify_password(PASSWORD, bad) is False
    each([None, "", "scrypt$bad", "bcrypt$16384$8$1$c2FsdA$aGFzaA", "scrypt$x$8$1$c2FsdA$aGFzaA",
                                     "scrypt$16384$8$1$!!!$!!!"], check)


def test_no_account_still_does_the_hash_work(monkeypatch):
    """Timing: a missing account runs scrypt like a real one (no "this e-mail exists" signal).
    Expected: scrypt called once for stored=None"""
    calls = []
    real = auth.hashlib.scrypt
    monkeypatch.setattr(auth.hashlib, "scrypt", lambda *a, **k: calls.append(1) or real(*a, **k))
    assert auth.verify_password(PASSWORD, None) is False and len(calls) == 1


def test_password_policy():
    assert auth.password_problem("short")
    assert auth.password_problem("a" * 12)
    assert auth.password_problem(PASSWORD) is None


# ------------------------------------------------------------------ rate limiter
def test_limiter_blocks_after_the_limit_and_clears():
    lim = auth.RateLimiter(3, 60)
    for _ in range(3):
        assert not lim.blocked("k")
        lim.hit("k")
    assert lim.blocked("k")
    lim.clear("k")
    assert not lim.blocked("k")


def test_checking_unknown_keys_stores_nothing():
    """Every sign-in checks three keys; with random e-mails those checks must not fill memory.
    Expected: no entries after 10,000 checks"""
    lim = auth.RateLimiter(5, 60)
    for i in range(10_000):
        lim.blocked(f"random-{i}@example.com")
    assert lim.hits == {}


def test_limiter_memory_is_bounded(monkeypatch):
    """Expected: never more than max_keys keys; the most recent ones are kept (still blocked)"""
    clock = [1000.0]
    monkeypatch.setattr(auth.time, "monotonic", lambda: clock[0])
    lim = auth.RateLimiter(1, 900, max_keys=100)
    for i in range(1000):
        clock[0] += 0.01
        lim.hit(f"k{i}")
        assert len(lim.hits) <= 100
    assert lim.blocked("k999") and not lim.blocked("k0")


def test_expired_keys_are_dropped(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(auth.time, "monotonic", lambda: clock[0])
    lim = auth.RateLimiter(1, 60)
    lim.hit("old")
    clock[0] = 61
    assert not lim.blocked("old") and "old" not in lim.hits


# ------------------------------------------------------------------ mail
class FakeSMTP:
    sent: ClassVar[list] = []

    def __init__(self, host, port, **kw):
        self.events = [("connect", host, port, "ssl" if kw.get("context") and port == 465 else "plain")]

    def starttls(self, context=None):
        self.events.append(("starttls",))

    def login(self, user, password):
        self.events.append(("login", user))

    def send_message(self, msg):
        self.events.append(("send", msg["To"], msg["Subject"]))
        FakeSMTP.sent.append(self.events)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.mark.parametrize("case", [
    {"env": {"SMTP_PORT": "587"}, "steps": ["connect", "starttls", "login", "send"], "desc": "STARTTLS"},
    {"env": {"SMTP_PORT": "465"}, "steps": ["connect", "login", "send"], "desc": "implicit TLS"},
    {"env": {"SMTP_PORT": "25", "SMTP_STARTTLS": "false", "SMTP_USER": ""}, "steps": ["connect", "send"],
     "desc": "relay without TLS / login"},
])
def test_send_mail_modes(monkeypatch, case):
    monkeypatch.setenv("SMTP_HOST", "smtp.example.com")
    monkeypatch.setenv("SMTP_USER", "mailer")
    for k, v in case["env"].items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(auth.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(auth.smtplib, "SMTP_SSL", FakeSMTP)
    FakeSMTP.sent.clear()
    assert auth.send_mail("u@example.com", "Θέμα", "Κείμενο") is True
    assert [e[0] for e in FakeSMTP.sent[0]] == case["steps"]


def test_send_mail_without_smtp_or_on_failure(monkeypatch):
    """Expected: False without SMTP_HOST; False (no exception) when the server fails"""
    monkeypatch.delenv("SMTP_HOST", raising=False)
    assert auth.send_mail("u@example.com", "s", "b") is False
    monkeypatch.setenv("SMTP_HOST", "smtp.example.com")

    def down(*a, **k):
        raise OSError("connection refused")

    monkeypatch.setattr(auth.smtplib, "SMTP", down)
    assert auth.send_mail("u@example.com", "s", "b") is False
