"""Browser extension download (zip built once per browser + version)."""
import io
import json
import os
import zipfile
from urllib.parse import urlparse
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

# Same search paths as before the split: <backend>/browser-extension, then <repo>/browser-extension.
BACKEND_DIR = Path(__file__).resolve().parent.parent

router = APIRouter()


# --------------------- Browser extension download ---------------------
def _find_extension_dir() -> Path | None:
    candidates = [os.getenv("EXTENSION_DIR"),
                  BACKEND_DIR / "browser-extension",
                  BACKEND_DIR.parent / "browser-extension"]
    for candidate in candidates:
        if candidate and (Path(candidate) / "firefox" / "manifest.json").is_file():
            return Path(candidate)
    return None


EXTENSION_DIR = _find_extension_dir()
EXTENSION_BROWSERS = {"firefox": "Mozilla Firefox (128+)", "chrome": "Google Chrome / Edge / Brave"}


_ZIP_CACHE: dict[tuple[str, str, str], bytes] = {}


def company_server() -> str | None:
    """https origin of this deployment (PUBLIC_BASE_URL), or None (local / http)."""
    parts = urlparse(os.getenv("PUBLIC_BASE_URL", "").strip())
    return f"https://{parts.netloc}" if parts.scheme == "https" and parts.hostname else None


def _extension_zip(browser: str) -> bytes:
    """Zip of the extension folder, built once per browser+version+server (cached), so
    unauthenticated callers cannot make the server rebuild archives on every request.
    manifest.json sits at the root of the archive (required by Firefox and Chrome).
    On an HTTPS deployment the download is ready for THIS server: its address is added to
    host_permissions and written to nexguard-server.json (the extension's default API address)."""
    if EXTENSION_DIR is None:                    # callers check first; keeps the failure explicit
        raise FileNotFoundError("browser-extension folder not found")
    folder = EXTENSION_DIR / browser
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    server = company_server()
    key = (browser, manifest.get("version", ""), server or "")
    cached = _ZIP_CACHE.get(key)
    if cached is not None:
        return cached
    if server:
        manifest["host_permissions"] = [*manifest["host_permissions"], f"{server}/*"]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(folder.rglob("*")):
            if path.is_file() and not path.name.startswith(".") and "__pycache__" not in path.parts \
                    and path.name != "manifest.json":
                zf.write(path, path.relative_to(folder).as_posix())
        zf.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
        if server:
            zf.writestr("nexguard-server.json", json.dumps({"apiBase": server}) + "\n")
    _ZIP_CACHE[key] = buf.getvalue()
    return _ZIP_CACHE[key]


@router.get("/api/extension/info")
def extension_info():
    """Version and availability of the browser extension downloads (no secrets)."""
    if not EXTENSION_DIR:
        return {"available": False, "builds": []}
    builds = []
    for key, label in EXTENSION_BROWSERS.items():
        manifest = EXTENSION_DIR / key / "manifest.json"
        if manifest.is_file():
            data = json.loads(manifest.read_text(encoding="utf-8"))
            builds.append({"browser": key, "label": label, "version": data.get("version"),
                           "file": f"ai-shield-{key}.zip", "url": f"/downloads/ai-shield-{key}.zip",
                           "size_kb": round(len(_extension_zip(key)) / 1024)})
    return {"available": bool(builds), "builds": builds}


@router.get("/downloads/ai-shield-{browser}.zip", include_in_schema=False)
def download_extension(browser: str):
    if browser not in EXTENSION_BROWSERS or not EXTENSION_DIR or not (EXTENSION_DIR / browser).is_dir():
        raise HTTPException(status_code=404, detail="Extension build not found")
    version = json.loads((EXTENSION_DIR / browser / "manifest.json").read_text(encoding="utf-8")).get("version", "")
    return Response(content=_extension_zip(browser), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="ai-shield-{browser}-{version}.zip"',
                             "Cache-Control": "no-store"})
