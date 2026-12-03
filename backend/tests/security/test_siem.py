"""Forwarding of security events to a SIEM over syslog (security_log.configure_forwarding)."""
import json
import logging
import socket


from core import config_check
from observability import security_log
from security.helpers import each


def test_syslog_target_is_validated_at_startup():
    def check(case):
        problems = config_check.validate_environment({"SECURITY_LOG_SYSLOG": case["v"]})
        assert (not any("SECURITY_LOG_SYSLOG" in p for p in problems)) == case["ok"]
    each([{"v": "udp://siem.local:514", "ok": True, "desc": "udp"},
                                      {"v": "tcp://10.0.0.5:6514", "ok": True, "desc": "tcp"},
                                      {"v": "http://siem.local", "ok": False, "desc": "wrong scheme"},
                                      {"v": "udp://", "ok": False, "desc": "no host"}], check)


def test_events_reach_a_real_syslog_receiver_sanitized(monkeypatch):
    """The SIEM gets exactly the sanitized JSON line: forbidden fields (prompt, value…) never travel.
    Expected: one datagram with the event, without the prompt"""
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0))
    rx.settimeout(3)
    monkeypatch.setenv("SECURITY_LOG_SYSLOG", f"udp://127.0.0.1:{rx.getsockname()[1]}")
    logger = logging.getLogger("nexguard.security")
    before = list(logger.handlers)
    try:
        assert security_log.configure_forwarding() and security_log.configure_forwarding()   # idempotent
        assert len(logger.handlers) == len(before) + 1
        security_log.event("login_failed", user="a@example.com", prompt="ΑΦΜ 094014201", ip="198.51.100.7")
        data = rx.recv(4096).decode()
    finally:
        for h in logger.handlers[len(before):]:
            logger.removeHandler(h)
        rx.close()
    assert "nexguard:" in data and "094014201" not in data
    payload = json.loads(data.split("nexguard: ", 1)[1].rstrip("\x00"))
    assert payload["event"] == "login_failed" and payload["ip"] == "198.51.100.7" and "prompt" not in payload


def test_no_forwarding_without_setting(monkeypatch):
    monkeypatch.delenv("SECURITY_LOG_SYSLOG", raising=False)
    assert security_log.configure_forwarding() is False
