"""Encryption at rest for the few secrets the database must keep readable (today: TOTP secrets).

AES-256-GCM. The key is derived (HKDF-SHA256) from DATA_ENCRYPTION_KEY, which lives only in the
API's environment, never in the database or in backups. Each value is bound to its row
(associated data, e.g. "user_mfa:42"), so a ciphertext copied to another row does not decrypt.

Format: "v1:" + base64url(12-byte nonce + ciphertext + tag). Values without the prefix are
legacy plaintext: they are read as they are and re-encrypted by the caller.
Key rotation: put the old key in DATA_ENCRYPTION_KEY_OLD; values are read with either key and
re-written with the new one.
"""
from __future__ import annotations

import base64
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PREFIX = "v1:"
_INFO = b"nexguard-data-at-rest-v1"


class DecryptError(ValueError):
    pass


def _derive(material: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_INFO).derive(material.encode())


def subkey(purpose: str) -> bytes:
    """A separate 256-bit key for another use (e.g. keyed pseudonyms), derived from DATA_ENCRYPTION_KEY:
    the encryption key itself is never reused for anything else."""
    current = os.getenv("DATA_ENCRYPTION_KEY", "")
    if not current:
        raise RuntimeError("DATA_ENCRYPTION_KEY is not set")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"nexguard-subkey:" + purpose.encode()).derive(current.encode())


def _keys() -> list[bytes]:
    current = os.getenv("DATA_ENCRYPTION_KEY", "")
    if not current:
        raise RuntimeError("DATA_ENCRYPTION_KEY is not set")
    keys = [_derive(current)]
    if os.getenv("DATA_ENCRYPTION_KEY_OLD"):
        keys.append(_derive(os.environ["DATA_ENCRYPTION_KEY_OLD"]))
    return keys


def is_encrypted(value: str | None) -> bool:
    return bool(value) and value.startswith(PREFIX)


def encrypt(plaintext: str, aad: str) -> str:
    nonce = secrets.token_bytes(12)
    sealed = AESGCM(_keys()[0]).encrypt(nonce, plaintext.encode(), aad.encode())
    return PREFIX + base64.urlsafe_b64encode(nonce + sealed).decode().rstrip("=")


def _parts(value: str) -> tuple[bytes, bytes]:
    """(nonce, ciphertext+tag) of a "v1:" value; DecryptError when it is not even well-formed."""
    raw = value[len(PREFIX):]
    try:
        blob = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except ValueError as exc:                     # binascii.Error: damaged value
        raise DecryptError("stored value is damaged (not base64)") from exc
    if len(blob) < 12 + 16:                       # nonce + GCM tag
        raise DecryptError("stored value is damaged (too short)")
    return blob[:12], blob[12:]


def decrypt(value: str, aad: str) -> str:
    """Plaintext of `value` (legacy plaintext is returned unchanged). DecryptError if no key fits
    or the value was moved to another row."""
    if not is_encrypted(value):
        return value
    nonce, sealed = _parts(value)
    for key in _keys():
        try:
            return AESGCM(key).decrypt(nonce, sealed, aad.encode()).decode()
        except InvalidTag:     # wrong key (or tampered): try the next key
            continue
    raise DecryptError("stored value cannot be decrypted with DATA_ENCRYPTION_KEY(_OLD)")


def needs_rewrite(value: str, aad: str) -> bool:
    """Legacy plaintext, or encrypted with the old key."""
    if not is_encrypted(value):
        return True
    try:
        nonce, sealed = _parts(value)
        AESGCM(_keys()[0]).decrypt(nonce, sealed, aad.encode())
    except (InvalidTag, DecryptError):
        return True
    return False
