"""The extension's content script (prompt-guard.js) in a real browser.

A fake chat page is served at https://chatgpt.com/ (and https://chat.deepseek.com/) through
Playwright request interception: nothing reaches the network. The real pseudonym-core.js and
prompt-guard.js run on it; the background worker is replaced by a scripted fake that answers
runtime.sendMessage, and records every message. The page records what it would have sent.

What is proven here: Enter / click / form submit are held until the check; ALLOW sends the
original; BLOCK and every failure send NOTHING (NO SCAN - NO SEND); REDACT sends pseudonyms
only; WARN needs confirmation; Safe Redirect hands off instead of sending; an attached file is
held, and a blocked file never reaches the page. The live AI sites still need a manual check
(their markup changes); see docs/browser-extension.md.
"""
import json
from pathlib import Path

import pytest

from .test_frontend_browser import REQUIRED, browser  # noqa: F401  (shared module fixture)

EXT = Path(__file__).resolve().parents[3] / "browser-extension" / "src"
AFM = "094014201"

PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>fake chat</title></head><body>
<form id="chat"><textarea data-testid="prompt-textarea" rows="3" cols="60"></textarea>
<input type="file" id="upload"><button data-testid="send-button" type="submit">Send</button></form>
<script>
  window.__sent = []; window.__attached = [];
  document.getElementById("chat").addEventListener("submit", e => {
    e.preventDefault();
    const ta = document.querySelector("textarea");
    window.__sent.push(ta.value); ta.value = "";
  });
  document.getElementById("upload").addEventListener("change", e => {
    window.__attached.push([...e.target.files].map(f => f.name));
  });
</script></body></html>"""

# Fake background worker. window.__plan[type] = list of answers (the last one repeats);
# "throw" makes sendMessage reject (backend unreachable). PSEUDONYMIZE uses the real engine.
FAKE_EXTENSION = """
window.__messages = []; window.__plan = {};
const vault = () => (window.__vault ||= window.AIShieldPseudo.newVault());
window.chrome = {
  runtime: {
    id: "fake-extension",
    sendMessage: async msg => {
      window.__messages.push(JSON.parse(JSON.stringify(msg)));
      if (msg.type === "AI_SHIELD_PSEUDONYMIZE")
        return window.AIShieldPseudo.pseudonymize(vault(), msg.prompt, msg.entities, msg.allowedPrefixes);
      const queue = window.__plan[msg.type] || [];
      const answer = queue.length > 1 ? queue.shift() : queue[0];
      if (answer === "throw") throw new Error("Could not establish connection");
      return answer === undefined ? { error: "no answer planned" } : answer;
    },
    onMessage: { addListener() {} }
  },
  storage: { local: { get: async () => ({ settings: {} }) } }
};
"""


def allow():
    return {"action": "ALLOW", "risk": "LOW", "forward_allowed": True, "entities": [], "reason": "ok"}


def redact(text, value, token_type="AFM"):
    start = text.index(value)
    return {"action": "REDACT", "risk": "MEDIUM", "forward_allowed": True, "redact_token_types": [token_type],
            "entities": [{"type": token_type, "token_type": token_type, "start": start, "end": start + len(value)}]}


@pytest.fixture
def chat(browser):  # noqa: F811
    pages = []

    def open_chat(host="chatgpt.com", plan=None):
        context = browser.new_context()
        page = context.new_page()
        page.route(f"https://{host}/**", lambda r: r.fulfill(status=200, content_type="text/html", body=PAGE))
        problems = []
        page.on("pageerror", lambda e: problems.append(str(e)))
        page.add_init_script(FAKE_EXTENSION)
        page.goto(f"https://{host}/")
        page.add_script_tag(path=str(EXT / "pseudonym-core.js"))
        page.add_script_tag(path=str(EXT / "prompt-guard.js"))
        page.evaluate("plan => { window.__plan = plan; }", plan or {})
        page.problems = problems
        pages.append(context)
        return page
    yield open_chat
    for c in pages:
        c.close()


def wait(page, js, timeout_ms=4000):
    for _ in range(timeout_ms // 50):
        if page.evaluate(js):
            return True
        page.wait_for_timeout(50)
    return False


def toast_has(text):
    """JS condition: the guard's notice (appended to <html>, outside <body>) contains text."""
    return f"(document.querySelector('[data-ai-shield=toast]')?.textContent || '').includes({json.dumps(text)})"


def messages(page, kind):
    return [m for m in page.evaluate("window.__messages") if m["type"] == kind]


def type_prompt(page, text):
    page.fill("textarea", text)
    page.focus("textarea")


def test_allow_sends_the_original_after_the_check(chat):
    """Enter is held, checked, then the very same text is sent once.
    Expected: one scan, one send with the original text"""
    page = chat(plan={"AI_SHIELD_SCAN_PROMPT": [allow()]})
    type_prompt(page, "Γράψε μια περίληψη για τη συνάντηση")
    page.keyboard.press("Enter")
    assert wait(page, "window.__sent.length === 1")
    assert page.evaluate("window.__sent") == ["Γράψε μια περίληψη για τη συνάντηση"]
    scans = messages(page, "AI_SHIELD_SCAN_PROMPT")
    assert len(scans) == 1 and scans[0]["providerKey"] == "chatgpt"
    assert page.problems == []


def test_block_sends_nothing(chat):
    """BLOCK: the prompt never leaves, by Enter or by the Send button.
    Expected: no send, a BLOCK notice"""
    page = chat(plan={"AI_SHIELD_SCAN_PROMPT": [{"action": "BLOCK", "risk": "CRITICAL", "reason": "Κωδικός.",
                                                 "forward_allowed": False, "entities": [], "safe_rewrite": None}]})
    type_prompt(page, "password: Summer2026!x")
    page.keyboard.press("Enter")
    assert wait(page, toast_has("BLOCK"))
    page.click("button[data-testid=send-button]")
    page.wait_for_timeout(600)
    assert page.evaluate("window.__sent") == []
    assert len(messages(page, "AI_SHIELD_SCAN_PROMPT")) == 2


@pytest.mark.parametrize("case", [{"answer": "throw", "desc": "background unreachable"},
                                  {"answer": {"error": "503"}, "desc": "scanner error"},
                                  {"answer": {"action": "SOMETHING_NEW", "forward_allowed": True}, "desc": "unknown action"},
                                  {"answer": {"action": "ALLOW", "forward_allowed": False}, "desc": "ALLOW not forwardable"}])
def test_any_failure_sends_nothing(chat, case):
    """NO SCAN - NO SEND: errors, unknown answers or a refusal never send the prompt.
    Expected: no send"""
    page = chat(plan={"AI_SHIELD_SCAN_PROMPT": [case["answer"]]})
    type_prompt(page, "Γεια σου")
    page.click("button[data-testid=send-button]")
    assert wait(page, toast_has("ΔΕΝ") + " || " + toast_has("σταμάτησε") + " || " + toast_has("δεν επέτρεψε"))
    page.wait_for_timeout(300)
    assert page.evaluate("window.__sent") == []


def test_redact_sends_only_pseudonyms(chat):
    """The ΑΦΜ is replaced in the composer before sending; the real value never goes out.
    Expected: sent text has [AFM_001] and not the value"""
    text = f"Ο ΑΦΜ του πελάτη είναι {AFM}"
    page = chat(plan={"AI_SHIELD_SCAN_PROMPT": [redact(text, AFM)]})
    type_prompt(page, text)
    page.keyboard.press("Enter")
    assert wait(page, "window.__sent.length === 1")
    sent = page.evaluate("window.__sent[0]")
    assert "[AFM_001]" in sent and AFM not in sent
    assert AFM not in page.evaluate("document.documentElement.innerText")


def test_warn_needs_confirmation(chat):
    """WARN: declining sends nothing; accepting confirms with the backend, then sends.
    Expected: no send after Cancel; one send and a confirmWarning scan after OK"""
    warn = {"action": "WARN", "risk": "HIGH", "reason": "Ιατρικά δεδομένα.", "forward_allowed": False,
            "entities": [], "incident_id": 7}
    confirmed = {"action": "WARN", "risk": "HIGH", "forward_allowed": True, "entities": []}
    page = chat(plan={"AI_SHIELD_SCAN_PROMPT": [warn, warn, confirmed]})
    type_prompt(page, "Διάγνωση: διαβήτης τύπου 2")
    page.once("dialog", lambda d: d.dismiss())
    page.keyboard.press("Enter")
    assert wait(page, toast_has("ακυρώθηκε"))
    assert page.evaluate("window.__sent") == []
    page.once("dialog", lambda d: d.accept())
    page.keyboard.press("Enter")
    assert wait(page, "window.__sent.length === 1")
    last = messages(page, "AI_SHIELD_SCAN_PROMPT")[-1]
    assert last["confirmWarning"] is True and last["warnIncidentId"] == 7


def test_safe_redirect_hands_off_instead_of_sending(chat):
    """On an UNAPPROVED service, accepting the offer opens the company chat; nothing is sent here.
    Expected: AI_SHIELD_HANDOFF with the prompt, no send"""
    page = chat(host="chat.deepseek.com", plan={
        "AI_SHIELD_SCAN_PROMPT": [{**allow(), "redirect": {"provider_status": "UNAPPROVED", "mode": "offer"}}],
        "AI_SHIELD_HANDOFF": [{"ok": True}]})
    type_prompt(page, "Ανάλυσε τα έξοδα του Q3")
    page.once("dialog", lambda d: d.accept())
    page.keyboard.press("Enter")
    assert wait(page, "window.__messages.some(m => m.type === 'AI_SHIELD_HANDOFF')")
    page.wait_for_timeout(300)
    handoff = messages(page, "AI_SHIELD_HANDOFF")[0]
    assert handoff["prompt"] == "Ανάλυσε τα έξοδα του Q3" and handoff["providerKey"] == "deepseek"
    assert page.evaluate("window.__sent") == []


def test_blocked_file_never_reaches_the_page(chat, tmp_path):
    """A file picked in the chat is held; when the backend blocks it, the page never sees it.
    Expected: AI_SHIELD_SCAN_FILE sent; input emptied; page change handler not called"""
    f = tmp_path / "keys.txt"
    f.write_text("password: Summer2026!x", encoding="utf-8")
    page = chat(plan={"AI_SHIELD_SCAN_FILE": [{"action": "BLOCK", "reason": "Κωδικός.", "forward_allowed": False,
                                               "upload_original": False, "redirect": None}]})
    page.set_input_files("#upload", str(f))
    assert wait(page, "window.__messages.some(m => m.type === 'AI_SHIELD_SCAN_FILE')")
    assert wait(page, toast_has("Δεν επισυνάφθηκε"))
    assert page.evaluate("window.__attached") == []
    assert page.evaluate("document.getElementById('upload').files.length") == 0
    scan = messages(page, "AI_SHIELD_SCAN_FILE")[0]
    assert scan["filename"] == "keys.txt" and scan["handoff"] is False


def test_allowed_file_is_attached_once(chat, tmp_path):
    f = tmp_path / "agenda.txt"
    f.write_text("Sprint review on Tuesday", encoding="utf-8")
    page = chat(plan={"AI_SHIELD_SCAN_FILE": [{"action": "ALLOW", "forward_allowed": True, "upload_original": True}]})
    page.set_input_files("#upload", str(f))
    assert wait(page, "window.__attached.length === 1")
    assert page.evaluate("window.__attached") == [["agenda.txt"]]


def test_nothing_runs_without_the_extension_api(browser):  # noqa: F811
    """Loaded without a background (no chrome.runtime), the script does nothing and breaks nothing.
    Expected: page works, no errors"""
    context = browser.new_context()
    page = context.new_page()
    page.route("https://chatgpt.com/**", lambda r: r.fulfill(status=200, content_type="text/html", body=PAGE))
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto("https://chatgpt.com/")
    page.add_script_tag(path=str(EXT / "prompt-guard.js"))
    assert errors == [] and json.loads(page.evaluate("JSON.stringify(window.__sent)")) == []
    context.close()


# A page whose own code sends on Enter / click from a WINDOW-level capture listener (hotkey libraries,
# analytics wrappers and some editors register there). Capture listeners on window run before any on
# document, so a guard that listened on document would see the event only after the page had sent.
PAGE_WINDOW_HANDLERS = """<!doctype html><html><head><meta charset="utf-8"><title>fake chat</title></head><body>
<div id="composer"><textarea data-testid="prompt-textarea" rows="3" cols="60"></textarea>
<button data-testid="send-button" type="button">Send</button></div>
<script>
  window.__sent = [];
  const send = () => { const ta = document.querySelector("textarea"); if (ta.value) { window.__sent.push(ta.value); ta.value = ""; } };
  window.addEventListener("keydown", e => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); } }, true);
  window.addEventListener("click", e => { if (e.target.closest("[data-testid=send-button]")) send(); }, true);
</script></body></html>"""


@pytest.fixture
def chat_at_document_start(browser):  # noqa: F811
    """The guard injected the way the manifest declares it (run_at: document_start): before any page script."""
    contexts = []

    def open_chat(plan):
        context = browser.new_context()
        page = context.new_page()
        page.route("https://chatgpt.com/**", lambda r: r.fulfill(status=200, content_type="text/html",
                                                                 body=PAGE_WINDOW_HANDLERS))
        page.add_init_script(FAKE_EXTENSION + f"\nwindow.__plan = {json.dumps(plan)};")
        page.add_init_script(path=str(EXT / "pseudonym-core.js"))
        page.add_init_script(path=str(EXT / "prompt-guard.js"))
        page.goto("https://chatgpt.com/")
        contexts.append(context)
        return page
    yield open_chat
    for c in contexts:
        c.close()


@pytest.mark.parametrize("how", ["enter", "click"])
def test_block_holds_page_handlers_registered_on_window(chat_at_document_start, how):
    """BLOCK must also stop a page that sends from a window-level capture listener.
    Expected: nothing sent, by Enter or by click"""
    block = {"action": "BLOCK", "risk": "CRITICAL", "reason": "Κωδικός.", "forward_allowed": False,
             "entities": [], "safe_rewrite": None}
    page = chat_at_document_start({"AI_SHIELD_SCAN_PROMPT": [block]})
    type_prompt(page, "password: Summer2026!x")
    if how == "enter":
        page.keyboard.press("Enter")
    else:
        page.click("button[data-testid=send-button]")
    assert wait(page, toast_has("BLOCK"))
    page.wait_for_timeout(300)
    assert page.evaluate("window.__sent") == []


def test_allow_still_reaches_page_handlers_registered_on_window(chat_at_document_start):
    """After an ALLOW the guard's own replay must still reach such a page (no lost messages).
    Expected: the original text is sent once"""
    page = chat_at_document_start({"AI_SHIELD_SCAN_PROMPT": [allow()]})
    type_prompt(page, "Σύνοψη συνάντησης")
    page.click("button[data-testid=send-button]")
    assert wait(page, "window.__sent.length === 1")
    assert page.evaluate("window.__sent") == ["Σύνοψη συνάντησης"]
