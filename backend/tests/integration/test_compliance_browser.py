"""The Compliance Center in a real browser, served by the real app on the real database.

Everything the page loads (HTML, scripts, styles under the production CSP, every /api/v1/compliance call) is
answered by main.app through a TestClient signed in as the user: no fixture, no fake store. A DPO-style day:
open the organisation, find GDPR-32, attach evidence, try to mark it VERIFIED alone (refused by the server,
shown in the page), record a system in the data inventory, find the reports. Any JavaScript error or CSP
violation fails the test.

Needs the test database (AI_SHIELD_TEST_DATABASE_URL) and Chromium (CI provides both)."""
import json
import os
import re
from pathlib import Path

import pytest

from integration.helpers import unique_email

REQUIRED = os.getenv("AI_SHIELD_REQUIRE_BROWSER") == "1"
SITE = "http://localhost"
EL = json.loads((Path(__file__).resolve().parents[3] / "frontend" / "shared" / "i18n" / "el.json").read_text(encoding="utf-8"))
HOP_BY_HOP = {"content-length", "content-encoding", "transfer-encoding", "connection", "host", "cookie"}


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


def open_as(chromium, client, path):
    """A page whose every request to the site goes to the real app as this signed-in client."""
    page = chromium.new_page()
    problems = []
    page.on("console", lambda m: m.type == "error" and problems.append(m.text))
    page.on("pageerror", lambda e: problems.append(str(e)))

    def forward(route):
        req = route.request
        headers = {k: v for k, v in req.all_headers().items() if k.lower() not in HOP_BY_HOP}
        resp = client.client.request(req.method, req.url[len(SITE):], headers=headers, content=req.post_data_buffer)
        route.fulfill(status=resp.status_code, body=resp.content,
                      headers={k: v for k, v in resp.headers.items() if k.lower() not in HOP_BY_HOP})
    page.route(f"{SITE}/**", forward)
    page.goto(SITE + path)
    page.wait_for_load_state("networkidle")
    return page, problems


def field(page, label):
    """The control whose own caption starts with `label` (a label's text also includes its <option>s)."""
    caption = page.locator(":scope > span", has_text=re.compile("^" + re.escape(label)))   # the label's own caption
    return page.locator("label.cc-field").filter(has=caption).locator("input, textarea, select").first


def test_a_dpo_day_in_the_compliance_center(api, chromium, monkeypatch):
    monkeypatch.setenv("COMPLIANCE_MFA", "optional")
    admin = api.sign_in(api.new_user("admin")["email"])
    slug = unique_email("org").split("@")[0].replace(".", "-").replace("_", "-").lower()[:30]
    assert admin.post("/api/v1/compliance/tenants", json={"slug": slug, "name": "Ελληνική Λογισμικού ΑΕ"}).status_code == 201
    base = f"/api/v1/compliance/t/{slug}"

    page, problems = open_as(chromium, admin, "/compliance/")
    page.select_option("#tenantSelect", slug)
    page.wait_for_selector(".cc-kpis .cc-kpi")
    assert page.locator(".cc-kpis .cc-kpi").count() == 5
    assert page.locator("#disclaimer").inner_text().strip()          # the no-certification notice is always shown

    # Requirements -> GDPR-32 -> evidence
    page.click("#tabs .tab[data-tab=requirements]")
    page.locator("tr", has_text="GDPR-32").first.get_by_role("button", name=EL["compliance.open"]).click()
    page.wait_for_selector("#reqDetail .cc-req")
    field(page, EL["compliance.ev.title"]).fill("Πολιτική κρυπτογράφησης 2026")
    field(page, EL["compliance.ev.summary"]).fill("Εγκρίθηκε από τη Διοίκηση στις 10/11/2026.")
    page.get_by_role("button", name=EL["compliance.ev.add"]).click()
    page.wait_for_selector(".toast.ok")
    evidence = admin.get(f"{base}/evidence").json()["evidence"]
    assert [e["title"] for e in evidence] == ["Πολιτική κρυπτογράφησης 2026"]

    # VERIFIED by the same person, with unverified evidence: the server refuses, the page shows why
    page.locator("tr", has_text="GDPR-32").first.get_by_role("button", name=EL["compliance.open"]).click()
    page.wait_for_selector("#reqDetail .cc-req")
    page.locator("#reqDetail .cc-form select").first.select_option("VERIFIED")
    page.get_by_role("button", name=EL["compliance.req.set_status"]).click()
    page.wait_for_selector(".toast.error")
    status = next(r for r in admin.get(f"{base}/requirements").json()["requirements"] if r["id"] == "GDPR-32")["status"]
    assert status != "VERIFIED"

    # Registers -> data inventory -> new record
    page.click("#tabs .tab[data-tab=registers]")
    page.wait_for_load_state("networkidle")
    field(page, EL["compliance.reg.pick"]).select_option("gdpr_inventory")
    page.wait_for_selector("label.cc-field:has-text('Ταξινόμηση')")
    page.wait_for_load_state("networkidle")                 # the register view has finished re-rendering
    field(page, "Σύστημα / πηγή δεδομένων").fill("Μισθοδοσία (ERP)")
    field(page, "Κατηγορίες δεδομένων").fill("ταυτότητα, ΑΦΜ, IBAN εργαζομένων")
    field(page, "Ταξινόμηση").select_option(index=1)
    assert field(page, "Σύστημα / πηγή δεδομένων").input_value() == "Μισθοδοσία (ERP)"
    page.get_by_role("button", name=EL["compliance.reg.create"]).click()
    try:
        page.wait_for_selector("td:has-text('Μισθοδοσία (ERP)')", timeout=10_000)
    except Exception as exc:
        toasts = page.locator(".toast").all_inner_texts()
        raise AssertionError(f"record not listed; toasts={toasts}; view={page.locator('#view').inner_text()[:800]}") from exc
    assert [r["data"]["title"] for r in admin.get(f"{base}/registers/gdpr_inventory").json()["records"]] == ["Μισθοδοσία (ERP)"]

    # Reports: one HTML and one CSV link per report kind, both answered as attachments by the server
    page.click("#tabs .tab[data-tab=reports]")
    links = page.locator(".cc-reports a")
    kinds = admin.get("/api/v1/compliance/meta").json()["report_kinds"]
    assert links.count() == 2 * len(kinds)
    report = admin.get(links.first.get_attribute("href"))
    assert report.status_code == 200 and report.headers["content-disposition"].startswith("attachment;")

    # The refused VERIFIED is an HTTP 409, which Chromium also logs as a failed resource: expected, not an error.
    assert [p for p in problems if "status of 409" not in p] == []
