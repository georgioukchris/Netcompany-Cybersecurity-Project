"""Static guarantees of the browser extension code (DOM exposure, mandatory guard, no shared token).
The dynamic behaviour of the background worker is tested with Node in browser-extension/tests/."""
import json
import os
import re

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "browser-extension"))
BUILDS = ["chrome", "firefox"]


def src(build, name):
    """A file of a build: the manifest of that browser, every other file from the one source tree."""
    path = os.path.join(ROOT, "manifests", f"{build}.json") if name == "manifest.json" else os.path.join(ROOT, "src", name)
    with open(path, encoding="utf-8") as fh:
        return fh.read()


@pytest.mark.parametrize("case", [{"b": b, "desc": b} for b in BUILDS])
def test_content_script_never_writes_values_into_ai_page(case):
    """The content script on AI sites does not restore real values into the page DOM.
    Expected: no nodeValue writes, no vault listener, no restore call"""
    js = src(case["b"], "prompt-guard.js")
    assert not re.search(r"\.nodeValue\s*=", js)
    assert "AI_SHIELD_VAULT_UPDATED" not in js and "restoreText" not in js and "AI_SHIELD_RESTORE" not in js


@pytest.mark.parametrize("case", [{"b": b, "desc": b} for b in BUILDS])
def test_prompt_guard_cannot_be_disabled(case):
    """There is no user switch for Prompt Guard in the content script or the settings page.
    Expected: no promptGuardEnabled toggle"""
    assert "promptGuardEnabled" not in src(case["b"], "prompt-guard.js")
    assert 'id="promptGuardEnabled"' not in src(case["b"], "options.html")
    assert "promptGuardEnabled: true" in src(case["b"], "background.js")


@pytest.mark.parametrize("case", [{"b": b, "desc": b} for b in BUILDS])
def test_no_shared_token_anywhere(case):
    """The legacy shared X-Discovery-Token / SHADOW_INGEST_TOKEN is gone from the extension.
    Expected: absent"""
    for name in ("background.js", "options.js", "options.html", "prompt-guard.js"):
        text = src(case["b"], name)
        assert "X-Discovery-Token" not in text and "SHADOW_INGEST_TOKEN" not in text


@pytest.mark.parametrize("case", [{"b": b, "desc": b} for b in BUILDS])
def test_all_attachments_are_held(case):
    """Every attached file (not only PDFs) is held for inspection.
    Expected: no PDF-only filter in the attachment path"""
    js = src(case["b"], "prompt-guard.js")
    assert "isPdf" not in js and "holdIfFiles" in js


@pytest.mark.parametrize("case", [{"b": b, "desc": b} for b in BUILDS])
def test_modifier_enter_and_form_submit_guarded(case):
    """Ctrl/⌘+Enter and plain form submits are intercepted too.
    Expected: no early return on ctrlKey/metaKey; submit listener present"""
    js = src(case["b"], "prompt-guard.js")
    assert "event.ctrlKey || event.metaKey" not in js
    assert 'addEventListener("submit"' in js


def test_builds_are_identical_except_manifest():
    """Chrome and Firefox builds ship the same code by construction (one source tree; only the manifest and
    the files in extension_build.ONLY_FOR differ). Expected: same code files in both packages"""
    import io
    import zipfile
    from pathlib import Path

    import extension_build
    root = Path(ROOT)
    builds = {b: zipfile.ZipFile(io.BytesIO(extension_build.build_zip(root, b))) for b in BUILDS}
    names = {b: set(z.namelist()) - {"manifest.json"} - set(extension_build.ONLY_FOR) for b, z in builds.items()}
    assert names["chrome"] == names["firefox"] and "prompt-guard.js" in names["chrome"]
    for name in names["chrome"]:
        assert builds["chrome"].read(name) == builds["firefox"].read(name), name
    assert "managed_schema.json" in builds["chrome"].namelist() and "managed_schema.json" not in builds["firefox"].namelist()


def test_restore_view_uses_text_content_only():
    """The Restore view renders real values with textContent (no innerHTML).
    Expected: no innerHTML in restore.js"""
    js = src("chrome", "restore.js")
    assert not re.search(r"\.innerHTML\s*=|insertAdjacentHTML|outerHTML\s*=", js) and "textContent = res.text" in js


def test_manifest_csp_and_permissions():
    """Extension pages have a strict CSP and the manifest requests no extra permissions.
    Expected: script-src 'self'; only tabs/storage"""
    m = json.loads(src("chrome", "manifest.json"))
    assert "script-src 'self'" in m["content_security_policy"]["extension_pages"]
    assert set(m["permissions"]) == {"tabs", "storage"}


@pytest.mark.parametrize("case", [{"b": b, "desc": b} for b in BUILDS])
def test_safe_rewrite_is_offered_never_auto_sent(case):
    """On BLOCK the extension offers the safe version for review; it does not send it by itself.
    Expected: offer function used, no sendAgain inside it"""
    js = src(case["b"], "prompt-guard.js")
    body = js[js.index("async function offerSafeRewrite"):js.index("function setComposerText")]
    assert "await offerSafeRewrite(result, composer)" in js
    assert "sendAgain" not in body and "innerHTML" not in body


@pytest.mark.parametrize("case", [{"b": b, "desc": b} for b in BUILDS])
def test_click_bypass_flag_cannot_outlive_replay(case):
    """The 'our own click' flag is cleared right after the replayed click (no later unchecked click).
    Expected: bypassButton reset in the finally block"""
    assert "finally { bypassSubmitForm = null; bypassButton = null; }" in src(case["b"], "prompt-guard.js")


@pytest.mark.parametrize("case", [{"b": b, "desc": b} for b in BUILDS])
def test_additional_ai_sites_covered(case):
    """The guard also runs on Copilot, Perplexity, DeepSeek and Mistral.
    Expected: content script matches and provider keys present"""
    m = json.loads(src(case["b"], "manifest.json"))
    matches = m["content_scripts"][0]["matches"]
    for site in ("copilot.microsoft.com", "perplexity.ai", "chat.deepseek.com", "chat.mistral.ai"):
        assert any(site in x for x in matches), site
    js = src(case["b"], "prompt-guard.js")
    assert all(f'"{k}"' in js for k in ("copilot", "perplexity", "deepseek", "mistral"))


@pytest.mark.parametrize("case", [{"b": b, "desc": b} for b in BUILDS])
def test_guard_is_installed_before_the_page_and_first_in_capture(case):
    """The guard must see Enter / click / submit / file events before any handler of the page.
    It is injected at document_start (before page scripts, and with no unguarded window while the
    page loads), in every frame of the AI site, and listens in the capture phase on window (the
    first capture target). Regression test of audit finding EXT-01 (docs/security/AUDIT_2026-12.md).
    Expected: run_at document_start, all_frames, window capture listeners only"""
    cs = json.loads(src(case["b"], "manifest.json"))["content_scripts"][0]
    assert cs["run_at"] == "document_start" and cs.get("all_frames") is True
    assert cs["js"][0] == "pseudonym-core.js"
    js = src(case["b"], "prompt-guard.js")
    assert "document.addEventListener" not in js
    for event in ("click", "keydown", "submit", "input", "change", "drop", "paste"):
        assert re.search(rf'window\.addEventListener\("{event}",[^\n]*', js), event
