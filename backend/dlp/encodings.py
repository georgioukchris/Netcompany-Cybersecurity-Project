"""Encoded blobs a user can paste to slip a secret past pattern matching: base64, hex, URL percent-
encoding, HTML character references. A new encoding is one line in ENCODED_BLOB_DECODERS."""
from __future__ import annotations

import base64
import binascii
import html
import re
import urllib.parse
from collections.abc import Callable


# ---- Base64-wrapped secrets: decode bounded blobs and look for credentials / card data inside.
# 20+ chars: the shortest blob that matters, a bare 16-digit card number, is 22 chars + "==".
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_\-])[A-Za-z0-9+/_\-]{20,}+={0,2}+(?![A-Za-z0-9+/=_\-])")
MAX_B64_LEN = 4096
ENCODED_SECRET_TYPES = {"PRIVATE_KEY", "API_SECRET", "CONNECTION_STRING", "PASSWORD", "CREDIT_CARD", "IBAN"}
MAX_B64_BLOBS = 200        # blobs that decode to text, per encoding (each at most MAX_B64_LEN)


def _decode_base64(blob: str) -> str | None:
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), altchars=b"-_" if ("-" in blob or "_" in blob) else None,
                               validate=True)
        return raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


# ---- Other encodings a user can paste to slip a secret past pattern matching (audit 2026-12):
# hex ("34313131..." / "\x34\x31..." / "34 31 31 ..."), URL percent-encoding ("4111%201111...")
# and HTML character references ("&#52;&#49;..."). Same rule as base64: a bounded blob is decoded
# and the WHOLE blob is flagged when the decoded text holds a credential or card / account number.
_HEX_RE = re.compile(r"(?<![0-9A-Za-z\\])(?:(?:\\x|0x)?[0-9A-Fa-f]{2}[ :,]?){10,}+")
_HEX_DROP_RE = re.compile(r"\\x|0x|[ :,]")
_PCT_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9._~+/=:@!$&'()*,;\-])++")
_ENTITY_RE = re.compile(r"(?:&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,30});|[^\s&<>])++")


def _decode_hex(blob: str) -> str | None:
    digits = _HEX_DROP_RE.sub("", blob)
    if len(digits) % 2:
        return None
    try:
        return bytes.fromhex(digits).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None


def _decode_percent(blob: str) -> str | None:
    if blob.count("%") < 3:
        return None
    try:
        return urllib.parse.unquote(blob, errors="strict")
    except UnicodeDecodeError:
        return None


def _decode_entities(blob: str) -> str | None:
    if blob.count("&") < 3 or ";" not in blob:
        return None
    return html.unescape(blob)


# One table: a new encoding is one line here (regex that finds a bounded blob, decoder -> text or None).
ENCODED_BLOB_DECODERS: tuple[tuple[str, re.Pattern[str], Callable[[str], str | None]], ...] = (
    ("base64", _B64_RE, _decode_base64),
    ("hex", _HEX_RE, _decode_hex),
    ("percent", _PCT_RE, _decode_percent),
    ("html_entities", _ENTITY_RE, _decode_entities),
)
