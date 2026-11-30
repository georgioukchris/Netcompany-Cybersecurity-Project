"""Real-browser checks of the four pages (headless Chromium via Playwright).

The pages are served exactly as the backend mounts them (/, /login/, /app/, /admin/, /assets/)
with the production Content-Security-Policy, and /api/* is answered with synthetic fixtures,
so no database or AI key is needed. Any JavaScript error or CSP violation fails the test.

Skipped when Playwright or a Chromium browser is not installed (CI installs both).
"""
import http.server
import os
import json
import threading
import time
from pathlib import Path

import pytest

# CI sets AI_SHIELD_REQUIRE_BROWSER=1: there a missing browser is a failure, not a skip.
REQUIRED = os.getenv("AI_SHIELD_REQUIRE_BROWSER") == "1"
try:
    import playwright.sync_api as playwright_api
except ImportError:
    if REQUIRED:
        raise
    pytest.skip("playwright not installed", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[3]
FRONTEND = ROOT / "frontend"
MOUNTS = [("/assets/", "shared"), ("/admin/", "technical-dashboard"), ("/app/", "user-dashboard"),
          ("/login/", "login"), ("/", "website")]


def production_csp():
    import ast
    tree = ast.parse((ROOT / "backend" / "main.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "DASHBOARD_CSP":
            return "; ".join(ast.literal_eval(node.value.args[0]))
    raise AssertionError("DASHBOARD_CSP not found")


class Handler(http.server.SimpleHTTPRequestHandler):
    csp = production_csp()

    def translate_path(self, path):
        path = path.split("?", 1)[0].split("#", 1)[0]
        for prefix, folder in MOUNTS:
            if path.startswith(prefix):
                rest = path[len(prefix):] or "index.html"
                if rest.endswith("/"):
                    rest += "index.html"
                return str(FRONTEND / folder / rest)
        return str(FRONTEND / "website" / "missing")

    def end_headers(self):
        self.send_header("Content-Security-Policy", self.csp)
        super().end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def site():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


@pytest.fixture(scope="module")
def browser():
    with playwright_api.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception:
            try:
                b = p.chromium.launch(executable_path="/usr/bin/google-chrome")
            except Exception as exc:
                if REQUIRED:
                    raise
                pytest.skip(f"no Chromium available: {exc}")
        yield b
        b.close()


# ----------------------------------------------------------------- synthetic API
NOW = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())


def incident(i, **kw):
    base = {"id": i, "tool_name": "chatgpt", "user_id": "team:Finance", "action": "BLOCK", "risk": "CRITICAL",
            "status": "OPEN", "created_at": NOW, "status_updated_at": NOW, "assigned_to": None,
            "findings": [{"type": "CREDIT_CARD", "count": 1}], "categories": ["FINANCIAL"],
            "primary_category": "FINANCIAL", "content_type": "text", "user_confirmed_at": None}
    return {**base, **kw}


def intelligence():
    import sys
    sys.path.insert(0, str(ROOT / "backend"))
    from intelligence import build_intelligence
    bucket = int(time.time()) // 3600 * 3600
    rows = [{"type": "CREDIT_CARD", "findings": 4, "incidents": 3}, {"type": "AFM", "findings": 6, "incidents": 4},
            {"type": "API_SECRET", "findings": 2, "incidents": 2}]
    return build_intelligence(rows, [{"bucket": bucket, "type": r["type"], "findings": r["findings"]} for r in rows],
                              [{"provider": "chatgpt", "type": r["type"], "findings": r["findings"]} for r in rows],
                              {"total": 12, "with_findings": 8}, 24, 3600)


class FakeApi:
    def __init__(self):
        self.incidents = [incident(1), incident(2, action="REDACT", risk="MEDIUM", status="ACKNOWLEDGED",
                                                findings=[{"type": "AFM", "count": 2}], categories=["PERSONAL"],
                                                primary_category="PERSONAL")]
        self.requests = []
        self.user = {"id": 1, "email": "admin@example.com", "name": "Admin Demo", "role": "admin"}

    def answer(self, method, path, body):
        self.requests.append((method, path))
        p = path.split("?")[0]
        if p == "/api/auth/me":
            return (200, {"user": self.user}) if self.user else (401, {"detail": "not signed in"})
        if p == "/api/auth/config":
            return 200, {"password_reset_email": False, "password_min": 12}
        if p == "/api/admin/incidents":
            return 200, {"incidents": self.incidents, "resolution_categories": {"FALSE_POSITIVE": "False positive"}}
        if p.startswith("/api/admin/incidents/") and method == "GET":
            x = next(i for i in self.incidents if i["id"] == int(p.rsplit("/", 1)[1]))
            return 200, {"incident": x, "activity": [], "analysis": {
                "source": "extension", "team_or_user": "Finance", "provider_policy_status": "APPROVED",
                "primary_category": x["primary_category"], "data_exposure": "Δεν στάλθηκε τίποτα.",
                "findings": [{"type": "CREDIT_CARD", "category": "FINANCIAL", "severity": "CRITICAL",
                              "policy_action": "BLOCK", "count": 1, "detected_by": "regex+luhn"}],
                "related": {"same_provider_24h": 1, "same_source_24h": 1, "same_source_open": 1},
                "recommendations": ["Ενημέρωση ομάδας"], "privacy_note": "Μόνο μεταδεδομένα."}}
        if p == "/api/admin/intelligence":
            return 200, intelligence()
        if p == "/api/admin/policy":
            return 200, {"rows": [{"category": "Οικονομικά", "type_labels": ["Κάρτα"], "action": "BLOCK", "why": "PCI-DSS"}]}
        if p == "/api/admin/shadow/inventory":
            return 200, {"tools": [{"id": 1, "provider_name": "ChatGPT", "category": "General", "domain": "chatgpt.com",
                                    "status": "APPROVED", "events_7d": 3, "teams": ["Finance"], "last_seen": NOW}]}
        if p == "/api/admin/shadow/events":
            return 200, {"events": []}
        if p == "/api/admin/users" and method == "GET":
            return 200, {"users": [self.user | {"status": "active", "password": True, "last_login_at": NOW},
                                   {"id": 2, "email": "user@example.com", "name": "User Demo", "role": "user",
                                    "status": "active", "password": True, "last_login_at": None}],
                         "me": 1, "mail_configured": False, "invite_hours": 72, "activity": []}
        if p == "/api/admin/installs":
            return 200, {"installs": [{"id": 5, "install_uid": "abc123", "extension_version": "2.2.0",
                                       "team_label": "Finance", "last_seen_at": NOW, "expires_at": "2099-01-01T00:00:00Z",
                                       "revoked_at": None}]}
        if p == "/api/admin/security-audit":
            return 200, {"events": []}
        if p == "/api/extension/info":
            return 200, {"builds": [{"browser": "chrome", "version": "2.2.0", "size_kb": 80,
                                     "url": "/downloads/ai-shield-chrome.zip"}]}
        if p == "/api/chat":
            return 200, {"status": "blocked", "action": "BLOCK", "risk": "CRITICAL", "reason": "Κάρτα πληρωμής.",
                         "findings": [{"type": "CREDIT_CARD", "count": 1}],
                         "safe_rewrite": {"text": "Η κάρτα [REMOVED_CREDIT_CARD] χρεώθηκε.", "action_after": "ALLOW",
                                          "removed": [{"type": "CREDIT_CARD", "label": "Κάρτα", "count": 1}]}}
        if p.startswith("/api/admin/users/") and method == "DELETE":
            return 200, {"deleted": True}
        return 404, {"detail": f"no fixture for {method} {p}"}


def open_page(browser, site, path, api, clock=False):
    page = browser.new_page()
    if clock:
        page.clock.install()          # timers (polling) advance only when the test says so
    problems = []
    page.on("console", lambda m: m.type == "error" and problems.append(m.text))
    page.on("pageerror", lambda e: problems.append(str(e)))

    def route(r):
        req = r.request
        status, data = api.answer(req.method, req.url.split(site, 1)[1], req.post_data)
        r.fulfill(status=status, content_type="application/json", body=json.dumps(data))
    page.route(f"{site}/api/**", route)
    page.goto(site + path)
    page.wait_for_load_state("networkidle")
    return page, problems


def test_admin_console_renders_without_errors_or_csp_violations(browser, site):
    api = FakeApi()
    page, problems = open_page(browser, site, "/admin/", api)
    page.wait_for_selector("#incidentRows tr[data-id]")
    assert problems == []
    assert page.locator("#incidentRows tr[data-id]").count() == 2
    # category colours come from CSS classes (strict CSP): the chip dot is not transparent
    dot = page.locator("#incidentRows .cat-chip i.dot").first
    assert dot.evaluate("e => getComputedStyle(e).backgroundColor") not in ("rgba(0, 0, 0, 0)", "transparent")
    widths = page.locator(".share-bar span").evaluate_all("els => els.map(e => e.style.width)")
    assert any(w not in ("", "0%") for w in widths)
    # extension installs load at start-up (they used to load only after a manual refresh)
    assert page.locator("#installRows code").first.inner_text() == "abc123"
    assert ("GET", "/api/admin/installs") in api.requests
    # the analyst is the signed-in admin; no settings dialog any more
    assert page.locator("#analystName2").inner_text() == "Admin Demo"
    assert page.locator("#settingsDialog").count() == 0


def test_new_incidents_appear_without_refresh(browser, site):
    api = FakeApi()
    page, problems = open_page(browser, site, "/admin/", api, clock=True)
    page.wait_for_selector("#incidentRows tr[data-id]")
    api.incidents.insert(0, incident(3))
    page.clock.run_for(31_000)                       # one polling interval
    page.wait_for_selector(".toast >> text=1 νέο περιστατικό")
    assert page.locator("#incidentRows tr[data-id]").count() == 3
    assert problems == []


def test_destructive_action_asks_in_page_and_cancel_does_nothing(browser, site):
    api = FakeApi()
    page, problems = open_page(browser, site, "/admin/", api)
    page.wait_for_selector('#userRows button[data-uact="delete"]')
    page.on("dialog", lambda d: pytest.fail("native browser dialog shown"))
    page.click('#userRows button[data-uact="delete"]')
    dlg = page.locator("dialog.confirm-dialog")
    dlg.wait_for()
    assert "user@example.com" in dlg.inner_text()
    assert page.evaluate("document.activeElement.textContent") == "Ακύρωση"     # safe default focus
    page.keyboard.press("Escape")
    page.wait_for_timeout(200)
    assert not any(m == "DELETE" for m, _ in api.requests)
    page.click('#userRows button[data-uact="delete"]')
    page.locator("dialog.confirm-dialog .btn-danger").click()
    page.wait_for_timeout(300)
    assert ("DELETE", "/api/admin/users/2") in api.requests
    assert problems == []


def test_user_dashboard_block_flow(browser, site):
    api = FakeApi()
    api.user = {"id": 2, "email": "user@example.com", "name": "User Demo", "role": "user"}
    page, problems = open_page(browser, site, "/app/", api)
    page.fill("#messageInput", "Η κάρτα 4111 1111 1111 1111 χρεώθηκε.")
    page.click("#sendBtn")
    page.wait_for_selector(".safe-rewrite")
    status = page.locator("#securityStatus")
    assert status.get_attribute("aria-live") == "polite" and "BLOCK" in status.inner_text()
    assert "[REMOVED_CREDIT_CARD]" in page.locator(".safe-rewrite pre").inner_text()
    assert page.locator('.dl[data-browser="chrome"]').get_attribute("href") == "/downloads/ai-shield-chrome.zip"
    assert page.locator('.dl[data-browser="firefox"]').get_attribute("aria-disabled") == "true"
    assert "user_id" not in json.dumps(api.requests)
    assert problems == []


@pytest.mark.parametrize("path", ["/", "/login/"])
def test_public_pages_load_with_images_and_fonts(browser, site, path):
    api = FakeApi()
    api.user = None                      # visitor, not signed in
    page, problems = open_page(browser, site, path, api)
    problems[:] = [p for p in problems if "401" not in p]   # /api/auth/me answers 401 to a visitor
    images = page.locator("img").evaluate_all("els => els.map(e => [e.src, e.naturalWidth])")
    assert images and all(w > 0 for _, w in images), images
    assert page.evaluate("document.fonts.check('600 16px Poppins')")
    assert problems == []


def test_login_messages_come_from_the_catalog(browser, site):
    api = FakeApi(); api.user = None
    page, problems = open_page(browser, site, "/login/", api)
    problems[:] = [p for p in problems if "401" not in p]
    catalog = json.loads((FRONTEND / "shared" / "i18n" / "el.json").read_text(encoding="utf-8"))
    page.click("#signinBtn")
    assert page.locator("#alert").inner_text() == catalog["login.error.email_password"]
    assert page.title() == catalog["login.page.1"]
    assert problems == []


def test_a_second_language_is_just_another_catalog(browser, site):
    """Serve a made-up 'xx' catalog (every text prefixed) and choose it: the page switches language
    without any code change, and no key is missing."""
    catalog = json.loads((FRONTEND / "shared" / "i18n" / "el.json").read_text(encoding="utf-8"))
    xx = {k: f"XX {v}" for k, v in catalog.items()}
    api = FakeApi()
    page = browser.new_page()
    problems = []
    page.on("console", lambda m: m.type == "error" and problems.append(m.text))
    page.add_init_script("localStorage.setItem('ng.lang', 'xx')")
    page.route(f"{site}/assets/i18n/xx.json", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps(xx)))
    page.route(f"{site}/api/**", lambda r: r.fulfill(status=200, content_type="application/json",
                                                    body=json.dumps(api.answer(r.request.method, r.request.url.split(site, 1)[1], None)[1])))
    page.goto(site + "/admin/")
    page.wait_for_selector("#incidentRows tr[data-id]")
    assert page.evaluate("document.documentElement.lang") == "xx"
    assert page.locator(".tab").first.text_content().startswith("XX ")
    assert page.locator('#incidentRows button[data-act="ACKNOWLEDGE"]').first.inner_text().startswith("XX ")
    assert problems == []
