"""Builds of the browser extension from ONE source tree (browser-extension/src) and a manifest per
browser (browser-extension/manifests/<browser>.json). Used by the in-app download
(api/routes_downloads.py), the store packages (scripts/package_extension.py) and `make extension`
(unpacked builds for development in browser-extension/build/<browser>/).

A change to the extension is made once in src/; a browser difference lives only in its manifest.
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


def find_root(backend_dir: Path) -> Path | None:
    """<EXTENSION_DIR>, <backend>/browser-extension (Docker image) or <repo>/browser-extension."""
    for candidate in (os.getenv("EXTENSION_DIR"), backend_dir / "browser-extension", backend_dir.parent / "browser-extension"):
        if candidate and (Path(candidate) / "src").is_dir() and (Path(candidate) / "manifests").is_dir():
            return Path(candidate)
    return None


def manifest(root: Path, browser: str, server: str | None = None) -> dict:
    data = json.loads((root / "manifests" / f"{browser}.json").read_text(encoding="utf-8"))
    if server:          # https://host of the company server: no permission prompt needed for it
        data["host_permissions"] = [*data["host_permissions"], f"{server}/*"]
    return data


def files(root: Path, browser: str) -> Iterator[tuple[str, Path]]:
    src = root / "src"
    for path in sorted(src.rglob("*")):
        if not path.is_file() or path.name.startswith(".") or "__pycache__" in path.parts:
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
