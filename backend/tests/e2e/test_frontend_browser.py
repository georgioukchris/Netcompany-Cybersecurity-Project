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
        except Exception:  # noqa: BLE001 - no bundled browser: try the system one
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
    from dlp.intelligence import build_intelligence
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
        self.contact_email = "sales@example.com"
        self.user = {"id": 1, "email": "admin@example.com", "name": "Admin Demo", "role": "admin"}
        self.honeytokens = [{"id": 4, "token_type": "IBAN", "label": "Συμβόλαιο Alpha v3", "value_hint": "…1156",
                             "created_by": "admin@example.com", "created_at": NOW, "revoked_at": None,
                             "hits": 1, "last_hit_at": NOW}]
        self.honey_hits = [{"id": 1, "honeytoken_id": 4, "label": "Συμβόλαιο Alpha v3", "token_type": "IBAN",
                            "incident_id": 1, "provider": "chatgpt", "source": "team:Finance", "observed_at": NOW}]
        self.handoffs = {"h" * 32: {"prompt": "Ανάλυσε τα έξοδα του Q3", "provider_key": "deepseek", "provider_name": "DeepSeek"}}

    def answer(self, method, path, body):
        self.requests.append((method, path))
        body = json.loads(body) if isinstance(body, str) and body else (body or {})
        p = path.split("?")[0]
        if p == "/api/auth/me":
            return (200, {"user": self.user}) if self.user else (401, {"detail": "not signed in"})
        if p == "/api/auth/config":
            return 200, {"password_reset_email": False, "password_min": 12}
        if p == "/api/admin/incidents":
            # Like the server: filter by status / risk, page with limit / offset, total + stats.
            from urllib.parse import parse_qs
            qs = {k: v[0] for k, v in parse_qs(path.split("?", 1)[1] if "?" in path else "").items()}
            active = {"OPEN", "ACKNOWLEDGED", "INVESTIGATING"}
            st = qs.get("status", "")
            rows = [x for x in self.incidents if (not st or (x["status"] in active if st == "ACTIVE" else x["status"] == st))
                    and (not qs.get("risk") or x["risk"] == qs["risk"])]
            off, lim = int(qs.get("offset", 0)), int(qs.get("limit", 50))
            count = lambda s_: sum(1 for x in self.incidents if x["status"] == s_)  # noqa: E731
            stats = {"open": count("OPEN"), "acknowledged": count("ACKNOWLEDGED"), "investigating": count("INVESTIGATING"),
                     "resolved": count("RESOLVED"), "active_critical": sum(1 for x in self.incidents if x["status"] in active and x["risk"] == "CRITICAL"),
                     "mttr_seconds": None, "latest_id": max([x["id"] for x in self.incidents] or [0]),
                     "providers": sorted({x["tool_name"] for x in self.incidents})}
            return 200, {"incidents": rows[off:off + lim], "total": len(rows), "stats": stats,
                         "resolution_categories": {"FALSE_POSITIVE": "False positive"}}
        if p.startswith("/api/admin/incidents/") and method == "GET":
            x = next(i for i in self.incidents if i["id"] == int(p.rsplit("/", 1)[1]))
            return 200, {"incident": x, "activity": [], "analysis": {
                "source": "extension", "team_or_user": "Finance", "provider_policy_status": "APPROVED",
                "primary_category": x["primary_category"], "data_exposure": "Δεν στάλθηκε τίποτα.",
                "findings": [{"type": "CREDIT_CARD", "category": "FINANCIAL", "severity": "CRITICAL",
                              "policy_action": "BLOCK", "count": 1, "detected_by": "regex+luhn"}],
                "related": {"same_provider_24h": 1, "same_source_24h": 1, "same_source_open": 1},
                "recommendations": ["Ενημέρωση ομάδας"], "privacy_note": "Μόνο μεταδεδομένα."},
                "leak_sources": [{"id": 4, "label": "Συμβόλαιο Alpha v3", "token_type": "IBAN", "value_hint": "…1156"}]
                if x["id"] == 1 else []}
        if p == "/api/admin/intelligence":
            return 200, intelligence()
        if p == "/api/admin/policy":
            return 200, {"rows": [{"category": "Οικονομικά", "type_labels": ["Κάρτα"], "action": "BLOCK", "why": "PCI-DSS"}],
                         "version": "v2-0123456789abcdef", "rules": {"CREDIT_CARD": "BLOCK", "EMAIL": "REDACT"},
                         "floors": {"CREDIT_CARD": "BLOCK"}, "labels": {"CREDIT_CARD": "Κάρτα", "EMAIL": "email"}}
        if p == "/api/admin/policy/versions":
            return 200, {"in_force": "v2-0123456789abcdef", "versions": [
                {"id": 2, "state": "active", "note": "PCI", "fingerprint": "0123456789abcdef", "canary_teams": []},
                {"id": 1, "state": "retired", "note": None, "fingerprint": "fedcba9876543210", "canary_teams": []}]}
        if p == "/api/auth/mfa" and method == "GET":
            return 200, {"enabled": True, "recovery_codes_left": 7, "required": True}
        if p == "/api/public/config":
            return 200, {"contact_email": self.contact_email}
        if p == "/api/auth/password":
            return 200, {"ok": True}
        if p == "/api/auth/forgot":
            return 200, {"ok": True, "message": "Αν υπάρχει ενεργός λογαριασμός με αυτό το email, στάλθηκε σύνδεσμος."}
        if p == "/api/admin/alerts":
            return 200, {"channels": [{"name": "webhook", "configured": True}, {"name": "email", "configured": False}],
                         "events": [{"key": "honeytoken_hit", "label": "x", "enabled": True}]}
        if p == "/api/admin/alerts/test":
            return 200, {"queued": True}
        if p == "/api/policy":
            return 200, {"rows": [{"category": "Οικονομικά & Πληρωμές", "type_labels": ["Κάρτα", "CVV"], "action": "BLOCK", "why": "PCI-DSS"},
                                  {"category": "Τραπεζικοί Λογαριασμοί", "type_labels": ["IBAN"], "action": "WARN_REDACT", "why": "x"}],
                         "version": "v3-0123456789abcdef"}
        if p == "/api/providers":
            return 200, {"providers": {"gemini": {"name": "Google Gemini", "models": ["gemini-2.5-flash", "gemini-2.5-pro"]}}}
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
        if p == "/api/admin/safe-redirect":
            return 200, {"mode": "offer", "days": 7, "ttl_seconds": 120, "created": 6, "redeemed": 5,
                         "unapproved_visits": 20, "by_provider": [{"provider_key": "deepseek", "provider_name": "DeepSeek",
                                                                  "created": 6, "redeemed": 5}],
                         "by_team": [{"team_label": "Finance", "created": 6, "redeemed": 5}]}
        if p == "/api/admin/honeytokens" and method == "GET":
            return 200, {"honeytokens": self.honeytokens, "hits": self.honey_hits, "types": ["AFM", "IBAN"]}
        if p == "/api/admin/honeytokens" and method == "POST":
            row = {"id": 9, "token_type": body["token_type"], "label": body["label"], "value_hint": "…4201",
                   "created_by": "admin@example.com", "created_at": NOW, "revoked_at": None, "hits": 0, "last_hit_at": None}
            self.honeytokens.append(row)
            return 200, {"honeytoken": row, "value": "094014201"}
        if p == "/api/handoff/redeem":
            found = self.handoffs.pop(body["token"], None)
            return (200, found) if found else (404, {"detail": "Ο σύνδεσμος μεταφοράς έληξε ή χρησιμοποιήθηκε ήδη."})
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


def test_incident_queue_is_filtered_and_paged_by_the_server(browser, site):
    """Filters go to the server; "more" asks for the next page; the CSV link carries the same filters.
    Expected: risk filter in the request; 30 -> 25 shown + more -> 30; export href with filters"""
    api = FakeApi()
    api.incidents = [incident(i, risk="HIGH" if i % 2 else "CRITICAL") for i in range(1, 31)]
    page, problems = open_page(browser, site, "/admin/", api)
    page.wait_for_selector("#incidentRows tr[data-id]")
    assert page.locator("#incidentRows tr[data-id]").count() == 25 and not page.locator("#moreRow").is_hidden()
    page.click("#moreBtn")
    for _ in range(30):
        if page.locator("#incidentRows tr[data-id]").count() == 30:
            break
        page.wait_for_timeout(100)
    assert page.locator("#incidentRows tr[data-id]").count() == 30 and page.locator("#moreRow").is_hidden()
    page.select_option("#riskFilter", "HIGH")
    for _ in range(30):
        if page.locator("#incidentRows tr[data-id]").count() == 15:
            break
        page.wait_for_timeout(100)
    assert any("risk=HIGH" in p for _, p in api.requests)
    assert page.locator("#incidentRows tr[data-id]").count() == 15
    assert "risk=HIGH" in page.locator("#exportCsv").get_attribute("href")
    assert page.locator("#kpiOpen").inner_text() == "30"
    assert problems == []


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


def test_user_dashboard_policy_and_models_come_from_the_server(browser, site):
    """The DLP panel and the model list are built from /api/policy and /api/providers.
    Expected: one line per server row (WARN_REDACT shows two tags), every server model offered"""
    api = FakeApi()
    page, problems = open_page(browser, site, "/app/", api)
    for _ in range(50):
        if page.locator("#policyLegend li").count() == 2 and page.locator("#model option").count() == 2:
            break
        page.wait_for_timeout(100)
    items = page.locator("#policyLegend li")
    assert items.count() == 2
    assert "Οικονομικά & Πληρωμές" in items.nth(0).inner_text()
    assert items.nth(1).locator(".tag").count() == 2
    assert page.locator("#model option").all_text_contents() == ["gemini-2.5-flash", "gemini-2.5-pro"]
    assert problems == []
    page.close()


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


def test_honeytokens_section_creates_shows_value_once_and_opens_the_leak(browser, site):
    api = FakeApi()
    page, problems = open_page(browser, site, "/admin/", api)
    page.wait_for_selector("#honeyRows tr")
    assert "Συμβόλαιο Alpha v3" in page.locator("#honeyRows").inner_text()
    assert page.locator("#honeyLeaked").inner_text() == "1"
    page.fill("#honeyLabel", "Μισθολόγιο 2027")
    page.select_option("#honeyType", "AFM")
    page.click("#honeyBtn")
    page.wait_for_selector("#honeyResult input")
    assert page.locator("#honeyResult input").input_value() == "094014201"
    assert ("POST", "/api/admin/honeytokens") in api.requests
    page.click("#honeyHits li.hit")                             # a leak opens its incident
    page.wait_for_selector("#caseBody .callout.warn")
    assert "Συμβόλαιο Alpha v3" in page.locator("#caseBody").inner_text()
    assert problems == []


def test_alert_channels_are_shown_and_testable(browser, site):
    """The Honeytokens section shows which alert channels are on and can send a test alert.
    Expected: webhook on, email off, test button posts"""
    api = FakeApi()
    page, problems = open_page(browser, site, "/admin/#honeytokens", api)
    for _ in range(50):
        if page.locator("#alertChannels span.on").count():
            break
        page.wait_for_timeout(100)
    assert page.locator("#alertChannels span.on").count() == 1
    assert "Webhook" in page.locator("#alertChannels").text_content()
    page.click("#alertTestBtn")
    for _ in range(30):
        if ("POST", "/api/admin/alerts/test") in api.requests:
            break
        page.wait_for_timeout(100)
    assert ("POST", "/api/admin/alerts/test") in api.requests
    assert problems == []
    page.close()


def test_safe_redirect_metrics(browser, site):
    page, problems = open_page(browser, site, "/admin/", FakeApi())
    page.wait_for_selector("#redirectProviderRows tr td b")
    assert page.locator("#redirectRate").inner_text() == "30%"
    assert "DeepSeek" in page.locator("#redirectProviderRows").inner_text()
    assert "UNAPPROVED_AI_MODE" in page.locator("#redirectMode").inner_text()
    assert problems == []


def test_handoff_link_fills_the_chat_once_and_leaves_the_address_bar(browser, site):
    api = FakeApi()
    api.user = {"id": 2, "email": "user@example.com", "name": "User Demo", "role": "user"}
    page, problems = open_page(browser, site, "/app/#handoff=" + "h" * 32, api)
    for _ in range(50):                                           # (wait_for_function would need unsafe-eval)
        if page.locator("#messageInput").input_value():
            break
        page.wait_for_timeout(100)
    assert page.locator("#messageInput").input_value() == "Ανάλυσε τα έξοδα του Q3"
    assert "DeepSeek" in page.locator("#securityStatus").inner_text()
    assert "handoff" not in page.url                              # token removed from the address bar
    assert not any(p == "/api/chat" for _, p in api.requests)    # never sent automatically
    page.goto("about:blank")
    page.goto(site + "/app/#handoff=" + "h" * 32)                 # second use: refused, nothing filled
    page.wait_for_selector("#securityStatus.error")
    assert page.locator("#messageInput").input_value() == ""
    assert [m for m in problems if "404" not in m] == []


def test_login_keeps_the_handoff_link(browser, site):
    """/app/#handoff=… -> login -> back to /app/ WITH the fragment, so the chat can redeem it."""
    api = FakeApi(); api.user = None
    page, _ = open_page(browser, site, "/login/?next=/app/#handoff=" + "h" * 32, api)

    def login(route):
        api.user = {"id": 2, "email": "user@example.com", "name": "User Demo", "role": "user"}
        route.fulfill(status=200, content_type="application/json", body=json.dumps({"redirect": "/app/"}))
    page.route(f"{site}/api/auth/login", login)
    page.fill("#email", "user@example.com")
    page.fill("#password", "correct horse battery")
    page.click("#signinBtn")
    for _ in range(50):
        if ("POST", "/api/handoff/redeem") in api.requests:
            break
        page.wait_for_timeout(100)
    assert ("POST", "/api/handoff/redeem") in api.requests
    assert page.locator("#messageInput").input_value() == "Ανάλυσε τα έξοδα του Q3"


def test_admin_sign_in_sets_up_mfa_and_shows_recovery_codes_once(browser, site):
    """Password -> MFA set-up step (key + app link, no session yet) -> code -> recovery codes -> console.
    Expected: key shown grouped, link is otpauth://, codes listed, continue goes to /admin/"""
    api = FakeApi(); api.user = None
    page, problems = open_page(browser, site, "/login/", api)
    secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

    def login(route):
        route.fulfill(status=200, content_type="application/json", body=json.dumps(
            {"mfa": "setup", "mfa_token": "c" * 43, "secret": secret,
             "otpauth_uri": f"otpauth://totp/NexGuard:admin?secret={secret}&issuer=NexGuard"}))
    sent = []

    def second(route):
        if route.request.method != "POST":
            return route.fallback()
        sent.append(json.loads(route.request.post_data))
        api.user = {"id": 1, "email": "admin@example.com", "name": "Admin Demo", "role": "admin"}
        route.fulfill(status=200, content_type="application/json", body=json.dumps(
            {"redirect": "/admin/", "recovery_codes": ["ABCD-EFGH", "JKLM-NPQR"]}))
    page.route(f"{site}/api/auth/login", login)
    page.route(f"{site}/api/auth/mfa", second)
    page.fill("#email", "admin@example.com")
    page.fill("#password", "correct horse battery")
    page.click("#signinBtn")
    page.wait_for_selector("#vMfa:not([hidden])")
    assert page.locator("#mfaSecret").text_content() == "JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP"
    assert page.locator("#mfaLink").get_attribute("href").startswith("otpauth://totp/")
    page.fill("#mfaCode", "123 456")
    page.click("#mfaBtn")
    page.wait_for_selector("#vRecovery:not([hidden])")
    assert sent == [{"mfa_token": "c" * 43, "code": "123 456"}]
    assert page.locator("#recoveryCodes li").all_text_contents() == ["ABCD-EFGH", "JKLM-NPQR"]
    page.click("#recoveryContinue")
    page.wait_for_url("**/admin/**")
    page.wait_for_selector("#myAccount .tag")
    assert "Ενεργή" in page.locator("#myAccount").text_content()
    assert [m for m in problems if "401" not in m and "404" not in m] == []


def test_forgot_password_is_offered_only_with_email_and_answers_neutrally(browser, site):
    """No SMTP: no link. With SMTP: link -> e-mail -> neutral message back on the sign-in view.
    Expected: hidden, then shown; POST /api/auth/forgot with the e-mail"""
    api = FakeApi(); api.user = None
    page, problems = open_page(browser, site, "/login/", api)
    assert page.locator("#forgotLink").is_hidden()
    page.route(f"{site}/api/auth/config", lambda r: r.fulfill(status=200, content_type="application/json",
                                                             body=json.dumps({"password_reset_email": True, "password_min": 12})))
    page.goto(f"{site}/login/")
    page.wait_for_selector("#forgotLink:not([hidden])")
    page.click("#forgotLink")
    page.fill("#forgotEmail", "maria@example.com")
    page.click("#forgotBtn")
    page.wait_for_selector("#vSignin:not([hidden])")
    assert "στάλθηκε σύνδεσμος" in page.locator("#alert").inner_text()
    assert ("POST", "/api/auth/forgot") in api.requests
    assert [m for m in problems if "401" not in m and "404" not in m] == []


def test_password_change_form_in_the_account_card(browser, site):
    """The account card changes the password with the current one (+ code when MFA is on).
    Expected: form with 4 fields (MFA on), mismatch caught locally, POST on success"""
    api = FakeApi()
    page, problems = open_page(browser, site, "/admin/#users", api)
    page.wait_for_selector("#myAccount .account-block button")
    page.locator("#myAccount .account-block").nth(1).locator("button").click()
    fields = page.locator("#myAccount .pw-form input")
    assert fields.count() == 4
    for i, v in enumerate(["Old-Passw0rd-xx", "New-Passw0rd-yy", "different", "123456"]):
        fields.nth(i).fill(v)
    page.click("#myAccount .pw-form button")
    page.wait_for_timeout(300)
    assert ("POST", "/api/auth/password") not in api.requests
    fields.nth(2).fill("New-Passw0rd-yy")
    page.click("#myAccount .pw-form button")
    for _ in range(30):
        if ("POST", "/api/auth/password") in api.requests:
            break
        page.wait_for_timeout(100)
    assert ("POST", "/api/auth/password") in api.requests
    assert problems == []


def test_contact_button_follows_the_deployment(browser, site):
    """The website's contact button uses CONTACT_EMAIL; without one it is hidden (no placeholder address).
    Expected: mailto with the configured address; hidden when none"""
    api = FakeApi(); api.user = None
    page, problems = open_page(browser, site, "/", api)
    page.wait_for_selector("#contactBtn:not([hidden])")
    assert page.locator("#contactBtn").get_attribute("href").startswith("mailto:sales@example.com")
    api2 = FakeApi(); api2.user = None; api2.contact_email = None
    page2, _ = open_page(browser, site, "/", api2)
    page2.wait_for_timeout(500)
    assert page2.locator("#contactBtn").is_hidden()
    assert [m for m in problems if "401" not in m] == []


def test_policy_versions_panel_and_guardrails(browser, site):
    """The DLP section lists the versions, and the draft editor never offers a weaker action than a type's
    floor (card numbers stay BLOCK). Expected: v2 in force; CREDIT_CARD select = [BLOCK]; EMAIL has all five"""
    api = FakeApi()
    page, problems = open_page(browser, site, "/admin/#dlp-policy", api)
    for _ in range(50):
        if page.locator("#policyVersions tbody tr").count():
            break
        page.wait_for_timeout(100)
    assert "v2-0123456789abcdef" in page.locator("#policyVersions").text_content()
    assert page.locator("#policyVersions tbody tr").count() == 2
    card = page.locator('select[data-type="CREDIT_CARD"] option').all_text_contents()
    email = page.locator('select[data-type="EMAIL"] option').all_text_contents()
    assert card == ["BLOCK"] and len(email) == 5
    assert problems == []
    page.close()
