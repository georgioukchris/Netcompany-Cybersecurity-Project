"""Static guarantees of the browser extension code (DOM exposure, mandatory guard, no shared token).
The dynamic behaviour of the background worker is tested with Node in browser-extension/tests/."""
import json
import os
import re

from security.helpers import each

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "browser-extension"))
BUILDS = ["chrome", "firefox"]


def src(build, name):
    """A file of a build: the manifest as packaged for that browser, every other file from the one source tree."""
    if name == "manifest.json":
        import extension_build
        from pathlib import Path
        return json.dumps(extension_build.manifest(Path(ROOT), build))
    with open(os.path.join(ROOT, "src", name), encoding="utf-8") as fh:
        return fh.read()


def test_content_script_never_writes_values_into_ai_page():
    """The content script on AI sites does not restore real values into the page DOM.
    Expected: no nodeValue writes, no vault listener, no restore call"""
    def check(case):
        js = src(case["b"], "prompt-guard.js")
        assert not re.search(r"\.nodeValue\s*=", js)
        assert "AI_SHIELD_VAULT_UPDATED" not in js and "restoreText" not in js and "AI_SHIELD_RESTORE" not in js
    each([{"b": b, "desc": b} for b in BUILDS], check)


def test_prompt_guard_cannot_be_disabled():
    """There is no user switch for Prompt Guard in the content script or the settings page.
    Expected: no promptGuardEnabled toggle"""
    def check(case):
        assert "promptGuardEnabled" not in src(case["b"], "prompt-guard.js")
        assert 'id="promptGuardEnabled"' not in src(case["b"], "options.html")
        assert "promptGuardEnabled: true" in src(case["b"], "background.js")
    each([{"b": b, "desc": b} for b in BUILDS], check)


def test_no_shared_token_anywhere():
    """The legacy shared X-Discovery-Token / SHADOW_INGEST_TOKEN is gone from the extension.
    Expected: absent"""
    def check(case):
        for name in ("background.js", "options.js", "options.html", "prompt-guard.js"):
            text = src(case["b"], name)
            assert "X-Discovery-Token" not in text and "SHADOW_INGEST_TOKEN" not in text
    each([{"b": b, "desc": b} for b in BUILDS], check)


def test_all_attachments_are_held():
    """Every attached file (not only PDFs) is held for inspection.
    Expected: no PDF-only filter in the attachment path"""
    def check(case):
        js = src(case["b"], "prompt-guard.js")
        assert "isPdf" not in js and "holdIfFiles" in js
    each([{"b": b, "desc": b} for b in BUILDS], check)


def test_modifier_enter_and_form_submit_guarded():
    """Ctrl/⌘+Enter and plain form submits are intercepted too.
    Expected: no early return on ctrlKey/metaKey; submit listener present"""
    def check(case):
        js = src(case["b"], "prompt-guard.js")
        assert "event.ctrlKey || event.metaKey" not in js
        assert 'addEventListener("submit"' in js
    each([{"b": b, "desc": b} for b in BUILDS], check)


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


def test_safe_rewrite_is_offered_never_auto_sent():
    """On BLOCK the extension offers the safe version for review; it does not send it by itself.
    Expected: offer function used, no sendAgain inside it"""
    def check(case):
        js = src(case["b"], "prompt-guard.js")
        body = js[js.index("async function offerSafeRewrite"):js.index("function setComposerText")]
        assert "await offerSafeRewrite(result, composer)" in js
        assert "sendAgain" not in body and "innerHTML" not in body
    each([{"b": b, "desc": b} for b in BUILDS], check)


def test_click_bypass_flag_cannot_outlive_replay():
    """The 'our own click' flag is cleared right after the replayed click (no later unchecked click).
    Expected: bypassButton reset in the finally block"""
    def check(case):
        assert "finally { bypassSubmitForm = null; bypassButton = null; }" in src(case["b"], "prompt-guard.js")
    each([{"b": b, "desc": b} for b in BUILDS], check)


def test_additional_ai_sites_covered():
    """The guard also runs on Copilot, Perplexity, DeepSeek and Mistral.
    Expected: content script matches and provider keys present"""
    def check(case):
        m = json.loads(src(case["b"], "manifest.json"))
        matches = m["content_scripts"][0]["matches"]
        for site in ("copilot.microsoft.com", "perplexity.ai", "chat.deepseek.com", "chat.mistral.ai"):
            assert any(site in x for x in matches), site
        js = src(case["b"], "guard-core.js")
        assert all(f'"{k}"' in js for k in ("copilot", "perplexity", "deepseek", "mistral"))
    each([{"b": b, "desc": b} for b in BUILDS], check)


def test_source_folder_loads_directly_in_every_browser():
    """browser-extension/src is a complete extension: Chrome "Load unpacked" on the folder, Firefox
    "Load Temporary Add-on" on its manifest.json. Every file the manifest names exists; both background
    forms are present (each browser ignores the other's); the version is the release version.
    Expected: no missing file, both forms, VERSION"""
    from pathlib import Path
    srcdir = Path(ROOT) / "src"
    m = json.loads((srcdir / "manifest.json").read_text(encoding="utf-8"))
    named = [m["background"]["service_worker"], *m["background"]["scripts"], m["options_page"], m["action"]["default_popup"],
             m["storage"]["managed_schema"], *[f for cs in m["content_scripts"] for f in cs["js"]]]
    assert [f for f in named if not (srcdir / f).is_file()] == []
    assert "gecko" in m["browser_specific_settings"]
    version = (Path(ROOT).parent / "VERSION").read_text(encoding="utf-8").strip()
    assert m["version"] == version
    matches = {u for cs in m["content_scripts"] for u in cs["matches"]}
    assert matches <= set(m["host_permissions"]), "every guarded AI site also needs its host permission"


def test_packages_carry_only_their_browser_keys():
    """Store packages: the shared manifest minus the other browser's keys. Expected: no foreign key left"""
    def check(build):
        m = json.loads(src(build, "manifest.json"))
        if build == "chrome":
            assert "browser_specific_settings" not in m and "scripts" not in m["background"]
        else:
            assert "service_worker" not in m["background"] and "storage" not in m and "minimum_chrome_version" not in m
    each(BUILDS, check)


def test_extension_texts_come_from_the_locale_catalogue():
    """All user-facing text of the extension is in _locales/el/messages.json (browser i18n API).
    Expected: default_locale el; no Greek text left in scripts or pages (except the AI sites' own Greek
    button labels the guard looks for); every msg()/data-i18n key exists; every catalogue key is used;
    placeholders match the $P1$… in each message"""
    from pathlib import Path
    srcdir = Path(ROOT) / "src"
    catalog = json.loads((srcdir / "_locales" / "el" / "messages.json").read_text(encoding="utf-8"))
    assert json.loads((srcdir / "manifest.json").read_text(encoding="utf-8"))["default_locale"] == "el"
    greek = re.compile(r"[Ͱ-Ͽ]")
    used = set()
    for path in [*srcdir.glob("*.js"), *srcdir.glob("*.html")]:
        text = path.read_text(encoding="utf-8")
        code = re.sub(r"//[^\n]*|/\*.*?\*/", "", text, flags=re.S) if path.suffix == ".js" else re.sub(r"<!--.*?-->", "", text, flags=re.S)
        leftovers = [line.strip() for line in code.splitlines() if greek.search(line) and "Αποστολή" not in line and "αποστολ/" not in line]
        assert leftovers == [], f"{path.name}: {leftovers[:3]}"
        markup = code if path.suffix == ".html" else ""          # (ext-i18n.js documents the attribute syntax)
        used |= set(re.findall(r'msg\("([a-z0-9_]+)"', text)) | set(re.findall(r'data-i18n="([a-z0-9_]+)"', markup))
        used |= {k for pair in re.findall(r'data-i18n-attr="([^"]+)"', markup) for k in re.findall(r":([a-z0-9_]+)", pair)}
    assert sorted(used - set(catalog)) == [] and sorted(set(catalog) - used) == []
    for key, entry in catalog.items():
        assert re.fullmatch(r"[a-z]+(_[a-z0-9]+)+", key) and not re.search(r"_\d+$", key), f"{key}: name the text, not a number"
        assert entry.get("description"), f"{key}: say where the text is shown (for translators)"
        named = {m.lower() for m in re.findall(r"\$([A-Za-z0-9_]+)\$", entry["message"])}
        assert named == set(entry.get("placeholders", {})), key


def test_the_text_function_is_never_shadowed():
    """msg() (ext-i18n.js) is the only way scripts get texts; a local `msg` variable or parameter would
    hide it and throw at runtime (this happened twice when the texts moved to _locales).
    Expected: `msg` declared only by the import line of each script, never as a parameter or local"""
    from pathlib import Path
    declare = re.compile(r"\b(?:let|var|const)\s+msg\b|\(\s*msg\s*[,)]|[,(]\s*msg\s*\)|\bmsg\s*=>|function\s*\w*\s*\([^)]*\bmsg\b")
    allowed = ("const msg = globalThis.NexGuardI18n", "const { msg", "const msg = (key")
    offenders = [f"{p.name}:{n}: {line.strip()}" for p in (Path(ROOT) / "src").glob("*.js")
                 for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1)
                 if declare.search(line) and not any(a in line for a in allowed)]
    assert offenders == []
