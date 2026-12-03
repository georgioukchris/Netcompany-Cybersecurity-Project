"""One release version: VERSION (repo root). The backend (/health, OpenAPI) and the extension
manifest must carry the same value. Change it with: make version VERSION=x.y.z"""
import json
from pathlib import Path

from version import __version__

ROOT = Path(__file__).resolve().parents[3]
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()

def test_backend_version_matches_version_file():
    assert __version__ == VERSION

def test_extension_manifest_version_matches():
    manifest = json.loads((ROOT / "browser-extension" / "src" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["version"] == VERSION

def test_health_reports_the_release_version():
    from security import fastapi_shim
    fastapi_shim.install()
    from api import routes_scan
    assert routes_scan.health()["version"] == VERSION
