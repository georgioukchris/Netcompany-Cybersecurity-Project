"""Authentication / authorization decisions for scan clients and extension credentials
(access.py, credentials.py). These are the exact functions the API dependencies call."""
from datetime import datetime, timedelta, timezone

import pytest

import access
import credentials as cred

NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)


def install_row(secret, **over):
    row = {"id": 7, "install_uid": "U" * 24, "secret_hash": cred.sha256(secret), "previous_secret_hash": None,
           "team_label": "Finance", "expires_at": NOW + timedelta(days=20), "revoked_at": None}
    row.update(over)
    return row


def test_no_identity_is_rejected():
    """A request without session or credential cannot scan (old /api/scan was anonymous).
    Expected: 401"""
    with pytest.raises(access.AccessDenied) as e:
        access.resolve_scan_client(None, None, lambda uid: None, lambda r: None)
    assert e.value.status == 401


@pytest.mark.parametrize("case", [
    {"desc": "empty", "value": ""}, {"desc": "old shared token", "value": "my_token"},
    {"desc": "wrong prefix", "value": "ngx0." + "U" * 24 + "." + "s" * 43},
    {"desc": "missing secret", "value": "ngx1." + "U" * 24},
    {"desc": "short secret", "value": "ngx1." + "U" * 24 + ".abc"},
    {"desc": "illegal characters", "value": "ngx1." + "U" * 24 + "." + "s" * 40 + "<script>"},
    {"desc": "too long", "value": "Bearer ngx1." + "U" * 24 + "." + "s" * 300},
])
def test_malformed_credentials_rejected(case):
    """Malformed or legacy credentials never reach the database lookup.
    Expected: None (rejected)"""
    assert cred.parse_credential(case["value"]) is None


def test_valid_credential_accepted_and_team_bound_server_side():
    """A valid install credential is accepted and the team comes from the server row.
    Expected: install client, team Finance"""
    secret = cred.new_secret()
    row = install_row(secret)
    header = "Bearer " + cred.format_credential(row["install_uid"], secret)
    c = access.resolve_scan_client(None, header, lambda uid: row if uid == row["install_uid"] else None, lambda r: None)
    assert c.kind == "install" and c.team == "Finance" and c.audit_id == "team:Finance"


@pytest.mark.parametrize("case", [
    {"desc": "wrong secret", "over": {}, "secret": "other", "code": "invalid"},
    {"desc": "revoked install", "over": {"revoked_at": NOW}, "secret": None, "code": "revoked"},
    {"desc": "expired credential", "over": {"expires_at": NOW - timedelta(seconds=1)}, "secret": None, "code": "expired"},
    {"desc": "unknown install", "over": None, "secret": None, "code": "invalid"},
])
def test_rejected_install_states(case):
    """Revoked, expired, unknown installs and wrong secrets are rejected.
    Expected: CredentialError with the given code"""
    secret = cred.new_secret()
    row = None if case["over"] is None else install_row(secret, **case["over"])
    with pytest.raises(cred.CredentialError) as e:
        cred.check_install(row, case["secret"] or secret, now=NOW)
    assert e.value.code == case["code"]


def test_reused_rotated_secret_revokes_install():
    """Presenting a secret that was already rotated away is treated as theft: the install is revoked.
    Expected: 401 + revoke callback called"""
    old, new = cred.new_secret(), cred.new_secret()
    row = install_row(new, previous_secret_hash=cred.sha256(old))
    revoked = []
    with pytest.raises(access.AccessDenied) as e:
        access.client_from_credential(cred.format_credential(row["install_uid"], old), lambda uid: row, revoked.append)
    assert e.value.reason == "reused" and revoked == [row]


def test_rotation_signalled_before_expiry():
    """A credential close to expiry is still valid but asks the extension to rotate.
    Expected: rotate"""
    secret = cred.new_secret()
    assert cred.check_install(install_row(secret, expires_at=NOW + timedelta(days=2)), secret, now=NOW) == "rotate"


def test_session_identity_comes_from_session_not_body():
    """The audit identity of a signed-in user is the session e-mail (body user_id is ignored).
    Expected: audit_id = session e-mail"""
    c = access.resolve_scan_client({"id": 3, "email": "maria@corp.gr"}, None, lambda u: None, lambda r: None)
    assert c.audit_id == "maria@corp.gr" and c.kind == "user"


def test_extension_only_endpoint_ignores_session():
    """Extension endpoints do not accept a browser session cookie as an install identity.
    Expected: 401 without a credential"""
    with pytest.raises(access.AccessDenied):
        access.resolve_scan_client({"id": 3, "email": "x@y.gr"}, None, lambda u: None, lambda r: None, allow_session=False)


def test_secrets_are_stored_hashed_and_unique():
    """Secrets and enrolment codes are high-entropy, unique and only their SHA-256 is stored.
    Expected: 64-hex hash, no collisions"""
    secrets_ = {cred.new_secret() for _ in range(200)}
    assert len(secrets_) == 200 and all(len(s) >= 43 for s in secrets_)
    assert len(cred.sha256("x")) == 64 and cred.sha256("x") != "x"


@pytest.mark.parametrize("case", [
    {"desc": "valid code normalised", "code": "abcd-efgh-jkmn-pqrs", "ok": True},
    {"desc": "valid code without dashes", "code": "ABCDEFGHJKMNPQRS", "ok": False},
    {"desc": "too short", "code": "ABCD-EFGH", "ok": False},
    {"desc": "symbols", "code": "AB$D-EFGH-JKMN-PQRS", "ok": False},
])
def test_enrollment_code_format(case):
    """Enrolment codes must match the strict one-time-code format.
    Expected: accepted only in the XXXX-XXXX-XXXX-XXXX form"""
    assert (cred.normalize_code(case["code"]) is not None) == case["ok"]


def test_enrollment_code_single_use_and_expiry():
    """A used or expired enrolment code cannot be reused.
    Expected: unusable"""
    assert cred.code_is_usable({"used_at": None, "expires_at": NOW + timedelta(hours=1)}, now=NOW)
    assert not cred.code_is_usable({"used_at": NOW, "expires_at": NOW + timedelta(hours=1)}, now=NOW)
    assert not cred.code_is_usable({"used_at": None, "expires_at": NOW - timedelta(seconds=1)}, now=NOW)


def test_old_secret_accepted_briefly_after_rotation():
    """Requests already in flight during a rotation are not mistaken for theft.
    Expected: ok within the grace window"""
    old, new = cred.new_secret(), cred.new_secret()
    row = install_row(new, previous_secret_hash=cred.sha256(old), rotated_at=NOW - timedelta(seconds=30))
    assert cred.check_install(row, old, now=NOW) == "ok"


def test_old_secret_after_grace_window_is_reuse():
    """After the grace window the rotated-away secret is treated as stolen.
    Expected: CredentialError reused"""
    old, new = cred.new_secret(), cred.new_secret()
    row = install_row(new, previous_secret_hash=cred.sha256(old), rotated_at=NOW - timedelta(seconds=cred.ROTATION_GRACE_SECONDS + 1))
    with pytest.raises(cred.CredentialError) as e:
        cred.check_install(row, old, now=NOW)
    assert e.value.code == "reused"
