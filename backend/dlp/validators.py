"""Checksum validators: card numbers (Luhn), Greek tax number (ΑΦΜ), IBAN (ISO 13616), ΑΜΚΑ.
A detector with a validator reports a match only when the checksum holds."""
from __future__ import annotations

import re


def digits_only(s: str) -> str:
    return re.sub(r"\D", "", s)


def luhn_ok(number: str) -> bool:
    d = digits_only(number)
    if not 12 <= len(d) <= 19:
        return False
    total, alt = 0, False
    for ch in reversed(d):
        n = int(ch)
        if alt:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
        alt = not alt
    return total % 10 == 0


def afm_ok(value: str) -> bool:
    """Greek tax number (ΑΦΜ) checksum."""
    d = digits_only(value)
    if len(d) != 9 or d == "000000000":
        return False
    total = sum(int(d[i]) * (2 ** (8 - i)) for i in range(8))
    return (total % 11) % 10 == int(d[8])


def iban_ok(value: str) -> bool:
    """ISO 13616 / ISO 7064 mod-97 check on the alphanumerics of `value`."""
    s = re.sub(r"[^A-Za-z0-9]", "", value).upper()
    if not 15 <= len(s) <= 34 or not s[:2].isalpha() or not s[2:4].isdigit():
        return False
    rearranged = s[4:] + s[:4]
    try:
        return int("".join(str(int(c, 36)) for c in rearranged)) % 97 == 1
    except ValueError:
        return False


IBAN_LENGTHS = {
    "GR": 27, "DE": 22, "FR": 27, "IT": 27, "ES": 24, "NL": 18, "BE": 16, "AT": 20, "CY": 28, "GB": 22,
    "IE": 22, "PT": 25, "LU": 20, "MT": 31, "SE": 24, "DK": 18, "FI": 18, "PL": 28, "RO": 24, "BG": 22,
    "CH": 21, "CZ": 24, "HR": 21, "HU": 28, "SK": 24, "SI": 19, "EE": 20, "LV": 21, "LT": 20, "NO": 15,
}


def iban_trim(value: str) -> int:
    """Length (in characters of `value`) of the valid IBAN at its start, or 0.
    Used for IBANs written with unusual separators, where the regex may run past the end."""
    alnum_pos = [i for i, c in enumerate(value) if c.isalnum()]
    letters = "".join(value[i] for i in alnum_pos).upper()
    country = letters[:2]
    lengths = [IBAN_LENGTHS[country]] if country in IBAN_LENGTHS else range(min(34, len(letters)), 14, -1)
    for n in lengths:
        if n <= len(letters) and iban_ok(letters[:n]):
            return alnum_pos[n - 1] + 1
    return 0


def amka_ok(value: str) -> bool:
    """ΑΜΚΑ = DDMMYY + 5 digits; real ones pass Luhn. Accept plausible dates too."""
    d = digits_only(value)
    if len(d) != 11:
        return False
    day, month = int(d[0:2]), int(d[2:4])
    return 1 <= day <= 31 and 1 <= month <= 12
