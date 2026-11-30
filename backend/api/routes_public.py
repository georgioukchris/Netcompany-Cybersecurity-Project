"""Public, non-sensitive endpoints: the website's contact address and /.well-known/security.txt."""
import os
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException
from fastapi.responses import PlainTextResponse

router = APIRouter()


def _contact(name: str) -> str | None:
    value = (os.getenv(name) or "").strip()
    return value if value and "@" in value and " " not in value and len(value) <= 254 else None


@router.get("/api/public/config")
def public_config():
    """What the public website may show (configured per deployment; nothing secret)."""
    return {"contact_email": _contact("CONTACT_EMAIL")}


@router.get("/.well-known/security.txt", include_in_schema=False)
def security_txt():
    """RFC 9116: where to report a vulnerability. SECURITY_CONTACT (else CONTACT_EMAIL);
    without a contact there is no file (404) rather than a wrong one."""
    contact = _contact("SECURITY_CONTACT") or _contact("CONTACT_EMAIL")
    if contact is None:
        raise HTTPException(status_code=404, detail="Not Found")
    expires = (datetime.now(timezone.utc) + timedelta(days=180)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    lines = [f"Contact: mailto:{contact}", f"Expires: {expires}", "Preferred-Languages: el, en"]
    base = (os.getenv("PUBLIC_BASE_URL") or "").rstrip("/")
    if base.startswith("https://"):
        lines.append(f"Canonical: {base}/.well-known/security.txt")
    return PlainTextResponse("\n".join(lines) + "\n")
