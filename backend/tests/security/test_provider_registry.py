"""config/providers.json is the single list of guarded AI services. Every place that hard-codes
the list must agree with it, so adding a provider is: edit providers.json, then fix what this
test reports (backend, database/migrations, the extension manifest, prompt-guard.js)."""
import json
import os
import re
from pathlib import Path


from security.helpers import schema_sql, each

from security import fastapi_shim

fastapi_shim.install()
os.environ.setdefault("DATABASE_URL", "postgresql://unused")
from api.schemas import SUPPORTED_AI_PROVIDERS  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
REGISTRY = json.loads((ROOT / "config" / "providers.json").read_text(encoding="utf-8"))["providers"]
KEYS = {p["key"] for p in REGISTRY}
INIT_SQL = schema_sql()          # every migration in order
BROWSERS = ("chrome", "firefox")


def test_registry_is_well_formed():
    assert len(KEYS) == len(REGISTRY), "duplicate provider key"
    for p in REGISTRY:
        assert re.fullmatch(r"[a-z][a-z0-9-]{1,30}", p["key"])
        assert p["default_status"] in {"APPROVED", "REVIEW", "UNAPPROVED"}
        assert p["catalog_domains"] and p["extension_matches"]
        assert all(m.startswith("https://") and m.endswith("/*") for m in p["extension_matches"])


def test_backend_accepts_exactly_the_registry():
    assert SUPPORTED_AI_PROVIDERS == KEYS


def test_init_sql_provider_lists_match():
    lists = re.findall(r"provider_key (?:NOT )?IN \(([^)]*)\)", INIT_SQL)
    assert len(lists) == 3
    for found in lists:
        assert set(re.findall(r"'([a-z0-9-]+)'", found)) == KEYS


def test_init_sql_catalog_rows_match():
    rows = set(re.findall(r"\('([a-z0-9-]+)', '([^']+)', '([a-z0-9.-]+)', '([^']+)', '([A-Z]+)'\)", INIT_SQL))
    expected = {(p["key"], p["name"], d, p["category"], p["default_status"])
                for p in REGISTRY for d in p["catalog_domains"]}
    assert rows == expected


def test_manifest_guards_every_registered_site():
    def check(browser):
        import extension_build
        manifest = extension_build.manifest(ROOT / "browser-extension", browser)
        expected = [m for p in REGISTRY for m in p["extension_matches"]]
        content_matches = [m for cs in manifest["content_scripts"] for m in cs["matches"]]
        assert sorted(set(content_matches)) == sorted(expected)
        assert set(expected) <= set(manifest["host_permissions"])
    each(BROWSERS, check)


def test_prompt_guard_maps_every_site_to_its_key():
    def check(browser):
        js = (ROOT / "browser-extension" / "src" / "guard-core.js").read_text(encoding="utf-8")
        mapping = js[js.index("const PROVIDERS ="):js.index('"unknown-ai"')]
        for p in REGISTRY:
            assert f', "{p["key"]}"]' in mapping, p["key"]
            for m in p["extension_matches"]:
                host = m[len("https://"):-2]
                assert f'"{host}"' in mapping, host
    each(BROWSERS, check)


def test_options_page_lists_every_registered_site():
    """The extension's settings page tells the user which AI sites are guarded.
    Expected: every catalog domain of the registry is listed there"""
    def check(browser):
        src = ROOT / "browser-extension" / "src"
        html = (src / "options.html").read_text(encoding="utf-8") + (src / "_locales" / "el" / "messages.json").read_text(encoding="utf-8")
        missing = [d for p in REGISTRY for d in p["catalog_domains"] if d not in html]
        assert not missing, f"{browser}/options.html does not list: {missing}"
    each(BROWSERS, check)
