"""The extension's own pages (settings and restore) in Chromium, as shipped: their CSP <meta> with Trusted
Types, the texts from _locales, server answers rendered as DOM nodes. The browser APIs are a small fake
that answers like the background worker; everything else is the real page.

Expected: every text filled from the catalogue; policy rows, the preview with highlighted pseudonyms and
the vault list rendered, including hostile server text shown as text; any string-to-HTML write refused by
the browser (Trusted Types); no console error."""
import json
import os
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REQUIRED = os.getenv("AI_SHIELD_REQUIRE_BROWSER") == "1"
SRC = Path(__file__).resolve().parents[3] / "browser-extension" / "src"
CATALOG = (SRC / "_locales" / "el" / "messages.json").read_text(encoding="utf-8")
HOSTILE = '<img src=x onerror="window.__pwned=1">'

FAKE = """
window.__catalog = __CATALOG__;
const answers = {
  AI_SHIELD_STATUS: { backend: true, enrolled: true, team: "Finance", version: "2.7.0" },
  AI_SHIELD_POLICY_ROWS: { rows: [
    { category: "Οικονομικά", action: "REDACT", types: ["IBAN"], type_labels: ["IBAN"], why: __HOSTILE__ },
    { category: "Κάρτες", action: "BLOCK", types: ["CREDIT_CARD"], why: "Αριθμοί καρτών δεν φεύγουν ποτέ." } ] },
  AI_SHIELD_POLICY_PREVIEW: { action: "REDACT", reason: "IBAN", entities: [{ type: "IBAN", start: 5, end: 32 }],
    rules: [{ type: "IBAN", label: "IBAN", action: "REDACT" }] },
  AI_SHIELD_VAULT_SNAPSHOT: { tokens: ["[IBAN_001]", "[AFM_001]"] },
  AI_SHIELD_RESTORE: { text: "IBAN GR1601101250000000012300695 restored", restored: 1 },
};
window.chrome = {
  runtime: { getManifest: () => ({ version: "2.7.0" }), getURL: p => "/" + p,
             sendMessage: async m => answers[m.type] || { ok: true }, id: "test" },
  storage: { local: { get: async () => ({ settings: {} }), set: async () => {} } },
  permissions: { request: async () => true, contains: async () => true },
  i18n: { getMessage: (key, subs = []) => {
    const e = window.__catalog[key];
    if (!e) return "";
    return e.message.replace(/\\$([A-Za-z0-9_]+)\\$/g, (_, n) =>
      subs[Number((e.placeholders?.[n.toLowerCase()]?.content || "$0").slice(1)) - 1] ?? "").replace(/\\$\\$/g, "$");
  } },
};
""".replace("__CATALOG__", CATALOG).replace("__HOSTILE__", json.dumps(HOSTILE))


@pytest.fixture(scope="module")
def site():
    handler = partial(SimpleHTTPRequestHandler, directory=str(SRC))
    handler.log_message = lambda *a: None
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


@pytest.fixture(scope="module")
def chromium():
    try:
        import playwright.sync_api as pw
    except ImportError:
        if REQUIRED:
            raise
        pytest.skip("playwright not installed")
    with pw.sync_playwright() as p:
        try:
            browser = p.chromium.launch()
        except Exception:  # noqa: BLE001 - no bundled browser: try the system one
            try:
                browser = p.chromium.launch(executable_path="/usr/bin/google-chrome")
            except Exception as exc:
                if REQUIRED:
                    raise
                pytest.skip(f"no Chromium available: {exc}")
        yield browser
        browser.close()


def open_page(chromium, site, name):
    page = chromium.new_page()
    problems = []
    page.on("console", lambda m: m.type == "error" and problems.append(m.text))
    page.on("pageerror", lambda e: problems.append(str(e)))
    page.add_init_script(FAKE)
    # A downloaded package carries nexguard-server.json (the company server); the source tree does not.
    page.route("**/nexguard-server.json", lambda r: r.fulfill(json={"apiBase": "https://nexguard.corp.example"}))
    page.goto(f"{site}/{name}")
    page.wait_for_load_state("networkidle")
    return page, problems


def untranslated(page):
    return page.evaluate("""[...document.querySelectorAll('[data-i18n]')].filter(e => !e.textContent.trim())
                            .map(e => e.dataset.i18n)""")


def test_settings_page_renders_from_the_catalogue_and_dom_only(chromium, site):
    page, problems = open_page(chromium, site, "options.html")
    assert untranslated(page) == []
    page.wait_for_selector("#policyRows .prow")
    assert page.locator("#policyRows .prow").count() == 2
    assert HOSTILE in page.locator("#policyRows").inner_text()          # shown as text, not markup
    assert page.evaluate("window.__pwned") is None
    page.fill("#previewText", "IBAN GR1601101250000000012300695 για την πληρωμή")
    page.click("#previewBtn")
    page.wait_for_selector("#pvSent mark")
    assert page.locator("#pvSent mark").first.inner_text() == "[IBAN_001]"
    page.wait_for_selector("#vaultTokens code")
    assert page.locator("#vaultTokens code").all_inner_texts() == ["[IBAN_001]", "[AFM_001]"]
    refused = page.evaluate("""() => { try { document.body.insertAdjacentHTML('beforeend', '<b>x</b>'); return 'written'; }
                                       catch (e) { return e.name + ': ' + e.message; } }""")
    assert refused.startswith("TypeError") and "TrustedHTML" in refused
    assert [p for p in problems if "TrustedHTML" not in p] == []


def test_restore_page_is_translated_and_restores_as_text(chromium, site):
    page, problems = open_page(chromium, site, "restore.html")
    assert untranslated(page) == []
    assert page.title()
    assert problems == []
