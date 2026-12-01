"""One release version: VERSION (repo root). The backend (/health, OpenAPI) and both extension
manifests must carry the same value. Change it with: make version VERSION=x.y.z"""
import json
from pathlib import Path

import pytest

from version import __version__

ROOT = Path(__file__).resolve().parents[3]
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()


def test_backend_version_matches_version_file():
    assert __version__ == VERSION


@pytest.mark.parametrize("browser", ["chrome", "firefox"])
def test_extension_manifest_version_matches(browser):
    manifest = json.loads((ROOT / "browser-extension" / "manifests" / f"{browser}.json").read_text(encoding="utf-8"))
    assert manifest["version"] == VERSION


def test_health_reports_the_release_version():
    from security import fastapi_shim
    fastapi_shim.install()
    from api import routes_scan
    assert routes_scan.health()["version"] == VERSION
