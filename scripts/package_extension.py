"""Build the store / signing packages of the browser extension:
dist/nexguard-<browser>-<version>.zip with manifest.json at the root (what AMO, the Chrome Web
Store and `web-ext sign` expect). Same file selection as the in-app download.

    python scripts/package_extension.py            # chrome + firefox
    python scripts/package_extension.py firefox
"""
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BROWSERS = ("chrome", "firefox")


def package(browser: str) -> Path:
    folder = ROOT / "browser-extension" / browser
    version = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))["version"]
    out = ROOT / "dist" / f"nexguard-{browser}-{version}.zip"
    out.parent.mkdir(exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(folder.rglob("*")):
            if path.is_file() and not path.name.startswith(".") and "__pycache__" not in path.parts:
                zf.write(path, path.relative_to(folder).as_posix())
    return out


if __name__ == "__main__":
    targets = sys.argv[1:] or list(BROWSERS)
    unknown = [b for b in targets if b not in BROWSERS]
    if unknown:
        sys.exit(f"unknown browser: {', '.join(unknown)} (use {', '.join(BROWSERS)})")
    for b in targets:
        print(package(b).relative_to(ROOT))
