"""Extension downloads (/downloads/ai-shield-<browser>.zip, /api/extension/info)."""
import io
import json
import os
import zipfile

import pytest

from security import fastapi_shim

fastapi_shim.install()
os.environ.setdefault("DATABASE_URL", "postgresql://unused")
from api import routes_downloads  # noqa: E402
from security.test_api_endpoints import expect_status  # noqa: E402
from security.helpers import each  # noqa: E402


@pytest.fixture(autouse=True)
def fresh_cache(monkeypatch):
    monkeypatch.setattr(routes_downloads, "_ZIP_CACHE", {})
    monkeypatch.delenv("PUBLIC_BASE_URL", raising=False)


def unzip(browser):
    return zipfile.ZipFile(io.BytesIO(routes_downloads._extension_zip(browser)))


def test_local_download_is_the_repository_build():
    """No HTTPS deployment: the zip is the folder as it is (manifest at the root, no server file).
    Expected: same manifest, no nexguard-server.json"""
    def check(browser):
        z = unzip(browser)
        names = z.namelist()
        assert "manifest.json" in names and "prompt-guard.js" in names and "nexguard-server.json" not in names
        import extension_build
        assert json.loads(z.read("manifest.json")) == extension_build.manifest(routes_downloads.EXTENSION_DIR, browser)
    each(["chrome", "firefox"], check)


@pytest.mark.parametrize("browser", ["chrome", "firefox"])
def test_company_download_is_ready_for_this_server(browser, monkeypatch):
    """On https://nexguard.company.gr the download may call that server without asking the user
    and uses it by default. Expected: host permission + nexguard-server.json; path / query ignored"""
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://nexguard.company.gr/some/path")
    z = unzip(browser)
    manifest = json.loads(z.read("manifest.json"))
    assert manifest["host_permissions"][-1] == "https://nexguard.company.gr/*"
    assert json.loads(z.read("nexguard-server.json")) == {"apiBase": "https://nexguard.company.gr"}
    assert z.namelist().count("manifest.json") == 1


def test_plain_http_base_url_adds_nothing(monkeypatch):
    monkeypatch.setenv("PUBLIC_BASE_URL", "http://intranet.local")
    assert "nexguard-server.json" not in unzip("chrome").namelist()


def test_info_and_unknown_browser():
    info = routes_downloads.extension_info()
    assert {b["browser"] for b in info["builds"]} == {"chrome", "firefox"}
    expect_status(lambda: routes_downloads.download_extension("edge"), 404)
