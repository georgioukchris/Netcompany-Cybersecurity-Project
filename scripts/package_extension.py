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
import sys
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
import extension_build  # noqa: E402  (one builder for the download, the packages and `make extension`)

BROWSERS = tuple(extension_build.BROWSERS)
EXTENSION = ROOT / "browser-extension"


def server_origin(server: str) -> str:
    parts = urlparse(server.strip())
    if parts.scheme != "https" or not parts.hostname or parts.path not in ("", "/") or parts.query:
        raise ValueError("--server must be https://host[:port] (no path)")
    return f"https://{parts.netloc}"


def package(browser: str, server: str | None = None) -> Path:
    origin = server_origin(server) if server else None
    version = extension_build.manifest(EXTENSION, browser)["version"]
    out = ROOT / "dist" / f"nexguard-{browser}-{version}.zip"
    out.parent.mkdir(exist_ok=True)
    out.write_bytes(extension_build.build_zip(EXTENSION, browser, origin))
    return out


def unpacked(browser: str) -> Path:
    """browser-extension/build/<browser>/ for "Load unpacked" (Chrome) / about:debugging (Firefox)."""
    return extension_build.build_dir(EXTENSION, browser, EXTENSION / "build" / browser)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build the extension packages into dist/")
    parser.add_argument("browsers", nargs="*", help="chrome and/or firefox (default: both)")
    parser.add_argument("--server", help="company server, e.g. https://nexguard.company.gr")
    parser.add_argument("--unpacked", action="store_true", help="unpacked builds in browser-extension/build/ (development)")
    args = parser.parse_args()
    unknown = [b for b in args.browsers if b not in BROWSERS]
    if unknown:
        parser.error(f"unknown browser: {', '.join(unknown)} (use {', '.join(BROWSERS)})")
    try:
        for b in args.browsers or BROWSERS:
            print((unpacked(b) if args.unpacked else package(b, args.server)).relative_to(ROOT))
    except ValueError as exc:
        parser.error(str(exc))
