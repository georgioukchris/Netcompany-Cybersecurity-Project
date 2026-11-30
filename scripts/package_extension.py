"""Build the store / signing packages of the browser extension:
dist/nexguard-<browser>-<version>.zip with manifest.json at the root (what AMO, the Chrome Web
Store and `web-ext sign` expect). Same file selection as the in-app download.

    python scripts/package_extension.py            # chrome + firefox
    python scripts/package_extension.py firefox
    python scripts/package_extension.py --server https://nexguard.company.gr

--server builds the company server's address into host_permissions, so a force-installed extension
reaches it without asking each user (otherwise the user grants it once in the extension settings).
"""
import argparse
import json
import zipfile
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
BROWSERS = ("chrome", "firefox")


def server_origin(server: str) -> str:
    parts = urlparse(server.strip())
    if parts.scheme != "https" or not parts.hostname or parts.path not in ("", "/") or parts.query:
        raise ValueError("--server must be https://host[:port] (no path)")
    return f"https://{parts.netloc}"


def package(browser: str, server: str | None = None) -> Path:
    folder = ROOT / "browser-extension" / browser
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    if server:
        manifest["host_permissions"] = [*manifest["host_permissions"], f"{server_origin(server)}/*"]
    out = ROOT / "dist" / f"nexguard-{browser}-{manifest['version']}.zip"
    out.parent.mkdir(exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(folder.rglob("*")):
            if path.is_file() and not path.name.startswith(".") and "__pycache__" not in path.parts \
                    and path.name != "manifest.json":
                zf.write(path, path.relative_to(folder).as_posix())
        zf.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build the extension packages into dist/")
    parser.add_argument("browsers", nargs="*", help="chrome and/or firefox (default: both)")
    parser.add_argument("--server", help="company server, e.g. https://nexguard.company.gr")
    args = parser.parse_args()
    unknown = [b for b in args.browsers if b not in BROWSERS]
    if unknown:
        parser.error(f"unknown browser: {', '.join(unknown)} (use {', '.join(BROWSERS)})")
    try:
        for b in args.browsers or BROWSERS:
            print(package(b, args.server).relative_to(ROOT))
    except ValueError as exc:
        parser.error(str(exc))
