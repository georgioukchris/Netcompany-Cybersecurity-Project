"""Builds of the browser extension from ONE source tree with ONE manifest: browser-extension/src/manifest.json.

That manifest is valid for Chrome and Firefox as it is, so the folder loads directly for development
(Chrome: Load unpacked -> browser-extension/src; Firefox: about:debugging -> Load Temporary Add-on ->
browser-extension/src/manifest.json). It carries both background forms (Chrome's service_worker, Firefox's
scripts) and Firefox's browser_specific_settings; each browser ignores the other's keys.

For the packages (in-app download api/routes_downloads.py, store packages scripts/package_extension.py,
`make extension`) the keys the target browser does not use are dropped (FOREIGN_KEYS), so store reviews
see a clean manifest. A new browser = one entry in BROWSERS and FOREIGN_KEYS; a new AI site = its URL
pattern in the manifest (content_scripts matches + host_permissions) and, if needed, its composer
selectors in prompt-guard.js.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import zipfile
from collections.abc import Iterator
from pathlib import Path

BROWSERS = {"firefox": "Mozilla Firefox (129+)", "chrome": "Google Chrome / Edge / Brave (137+)"}
# Files only one browser uses (anything else in src/ goes to every build).
ONLY_FOR = {"managed_schema.json": "chrome"}
# Manifest keys the browser does not use, removed from its package: (key,) or (key, sub-key).
FOREIGN_KEYS: dict[str, tuple[tuple[str, ...], ...]] = {
    "chrome": (("browser_specific_settings",), ("background", "scripts")),
    "firefox": (("background", "service_worker"), ("storage",), ("minimum_chrome_version",)),
}


def find_root(backend_dir: Path) -> Path | None:
    """<EXTENSION_DIR>, <backend>/browser-extension (Docker image) or <repo>/browser-extension."""
    for candidate in (os.getenv("EXTENSION_DIR"), backend_dir / "browser-extension", backend_dir.parent / "browser-extension"):
        if candidate and (Path(candidate) / "src" / "manifest.json").is_file():
            return Path(candidate)
    return None


def source_manifest(root: Path) -> dict:
    return json.loads((root / "src" / "manifest.json").read_text(encoding="utf-8"))


def manifest(root: Path, browser: str, server: str | None = None) -> dict:
    """The manifest of one browser's package: the shared manifest without the other browsers' keys."""
    if browser not in BROWSERS:
        raise ValueError(browser)
    data = source_manifest(root)
    for path in FOREIGN_KEYS[browser]:
        holder = data
        for key in path[:-1]:
            holder = holder.get(key, {})
        holder.pop(path[-1], None)
    if server:          # https://host of the company server: no permission prompt needed for it
        data["host_permissions"] = [*data["host_permissions"], f"{server}/*"]
    return data


def files(root: Path, browser: str) -> Iterator[tuple[str, Path]]:
    src = root / "src"
    for path in sorted(src.rglob("*")):
        if not path.is_file() or path.name.startswith(".") or "__pycache__" in path.parts or path.name == "manifest.json":
            continue
        if ONLY_FOR.get(path.name, browser) != browser:
            continue
        yield path.relative_to(src).as_posix(), path


def build_zip(root: Path, browser: str, server: str | None = None, signing_key: str | None = None) -> bytes:
    """The package: manifest.json at the root (what Chrome, Firefox, AMO and the Chrome Web Store
    expect); with `server`, also nexguard-server.json (the extension's default API address and the
    server's signing key, so verdicts are checked from the very first request)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, path in files(root, browser):
            zf.write(path, name)
        zf.writestr("manifest.json", json.dumps(manifest(root, browser, server), ensure_ascii=False, indent=2) + "\n")
        if server:
            zf.writestr("nexguard-server.json", json.dumps({"apiBase": server, **({"signingKey": signing_key} if signing_key else {})}) + "\n")
    return buf.getvalue()


def build_dir(root: Path, browser: str, out: Path) -> Path:
    """Unpacked build for "Load unpacked" / about:debugging (replaces `out`)."""
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    for name, path in files(root, browser):
        (out / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, out / name)
    (out / "manifest.json").write_text(json.dumps(manifest(root, browser), ensure_ascii=False, indent=2) + "\n",
                                       encoding="utf-8")
    return out
