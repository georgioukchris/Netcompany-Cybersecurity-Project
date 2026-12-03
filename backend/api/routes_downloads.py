"""Browser extension download (zip built once per browser + version + server)."""
import os
from pathlib import Path
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

import extension_build
from identity import signing

BACKEND_DIR = Path(__file__).resolve().parent.parent

router = APIRouter()

EXTENSION_DIR = extension_build.find_root(BACKEND_DIR)
EXTENSION_BROWSERS = extension_build.BROWSERS

_ZIP_CACHE: dict[tuple[str, str, str], bytes] = {}


def company_server() -> str | None:
    """https origin of this deployment (PUBLIC_BASE_URL), or None (local / http)."""
    parts = urlparse(os.getenv("PUBLIC_BASE_URL", "").strip())
    return f"https://{parts.netloc}" if parts.scheme == "https" and parts.hostname else None


def _version(browser: str) -> str:
    if EXTENSION_DIR is None:
        return ""
    return extension_build.manifest(EXTENSION_DIR, browser).get("version", "")


def _extension_zip(browser: str) -> bytes:
    """The package for a browser, built once per browser+version+server (cached), so unauthenticated
    callers cannot make the server rebuild archives on every request. On an HTTPS deployment the
    download is ready for THIS server (extension_build.build_zip)."""
    if EXTENSION_DIR is None:                    # callers check first; keeps the failure explicit
        raise FileNotFoundError("browser-extension folder not found")
    server = company_server()
    public = signing.public_key() if server else None
    key = (browser, _version(browser), f"{server or ''}|{public or ''}")
    if key not in _ZIP_CACHE:
        _ZIP_CACHE[key] = extension_build.build_zip(EXTENSION_DIR, browser, server, public)
    return _ZIP_CACHE[key]


@router.get("/api/extension/info")
def extension_info():
    """Version and availability of the browser extension downloads (no secrets)."""
    if not EXTENSION_DIR:
        return {"available": False, "builds": []}
    builds = [{"browser": key, "label": label, "version": _version(key),
               "file": f"ai-shield-{key}.zip", "url": f"/downloads/ai-shield-{key}.zip",
               "size_kb": round(len(_extension_zip(key)) / 1024)} for key, label in EXTENSION_BROWSERS.items()]
    return {"available": bool(builds), "builds": builds}


@router.get("/downloads/ai-shield-{browser}.zip", include_in_schema=False)
def download_extension(browser: str):
    if browser not in EXTENSION_BROWSERS or not EXTENSION_DIR:
        raise HTTPException(status_code=404, detail="Extension build not found")
    return Response(content=_extension_zip(browser), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="ai-shield-{browser}-{_version(browser)}.zip"',
                             "Cache-Control": "no-store"})
