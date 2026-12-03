"""Static rules for frontend/ (no browser needed). They keep the front-end consistent and the
strict CSP (no 'unsafe-inline') valid:

- shared assets live once, in frontend/shared (served at /assets/); pages do not carry copies;
- every `?v=` cache key equals VERSION (make version VERSION=x.y.z updates them);
- no inline <script>/<style>, style= or on*= attributes, not even inside JS template strings;
- no blocking alert()/confirm()/prompt(): pages use NG.toast / NG.confirmDialog (/assets/app.js);
- no placeholder links (href="#"); every page links the shared fonts;
- dashboards do not keep API URLs or tokens in browser storage.
"""
import re
from pathlib import Path

from security.helpers import each

ROOT = Path(__file__).resolve().parents[3]
FRONTEND = ROOT / "frontend"
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
PAGES = sorted([*FRONTEND.glob("*/index.html"), *FRONTEND.glob("*/404.html")])
SCRIPTS = sorted(FRONTEND.rglob("*.js"))
STYLES = sorted(FRONTEND.rglob("*.css"))
TEXT_FILES = PAGES + SCRIPTS + STYLES


def rel(path):
    return path.relative_to(ROOT).as_posix()


def test_pages_exist():
    assert {p.parent.name for p in PAGES} == {"website", "login", "user-dashboard", "technical-dashboard", "compliance-center"}


def test_shared_assets_are_not_duplicated_in_pages():
    copies = [rel(p) for p in FRONTEND.rglob("*") if p.is_file() and p.suffix in {".png", ".webp", ".woff", ".woff2"}
              and p.parent.parent.name != "shared" and p.parent.name != "shared"]
    assert copies == [], "keep fonts and images only in frontend/shared (served at /assets/)"


def test_large_images_are_compressed():
    for image in (FRONTEND / "shared" / "img").glob("*"):
        assert image.stat().st_size <= 100_000, f"{rel(image)} is over 100 KB: export a smaller WebP"


def test_cache_keys_match_version():
    def check(path):
        keys = set(re.findall(r"\?v=([\w.]+)", path.read_text(encoding="utf-8")))
        assert keys <= {VERSION}, f"{rel(path)}: ?v={keys} (run: make version VERSION={VERSION})"
    each(TEXT_FILES, check)


def test_no_inline_styles_or_scripts():
    def check(path):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"""\sstyle\s*=\s*["'`$]""", text), "inline style attribute: use a CSS class (strict CSP)"
        assert "<style" not in text, "inline <style>: move it to a .css file"
        assert not re.search(r"""\son[a-z]+\s*=\s*["']""", text), "inline event handler: use addEventListener"
        assert 'setAttribute("style"' not in text
        if path.suffix == ".html":
            assert not re.search(r"<script(?![^>]*\ssrc=)[^>]*>", text), "inline <script>: use an external file"
    each(PAGES + SCRIPTS, check)


def test_no_blocking_browser_dialogs():
    def check(path):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"(?<![\w.])(alert|confirm|prompt)\(", text), "use NG.toast / NG.confirmDialog"
    each(SCRIPTS, check)


def test_page_links_are_real_and_fonts_shared():
    def check(path):
        text = path.read_text(encoding="utf-8")
        assert 'href="#"' not in text, "placeholder link: use a real URL or a <button>"
        assert "/assets/fonts.css" in text
    each(PAGES, check)


def test_each_page_has_one_module_entry_point():
    def check(path):
        scripts = re.findall(r"<script[^>]*>", path.read_text(encoding="utf-8"))
        assert len(scripts) == 1 and 'type="module"' in scripts[0], "one <script type=module>; it imports the rest"
    each(PAGES, check)


def test_dashboards_use_the_shared_client_and_keep_no_credentials():
    def check(page):
        code = {p: p.read_text(encoding="utf-8") for p in (FRONTEND / page).rglob("*.js")}
        assert any('from "/assets/app.js"' in c for c in code.values())
        joined = "\n".join(code.values())
        assert "localStorage" not in joined and "sessionStorage" not in joined
        assert "X-Admin-Token" not in joined
        assert "fetch(" not in joined, "use NG.api (session cookie, 401 -> login, error details)"
        assert not re.search(r"\bwindow\.\w+\s*=", joined), "modules export what they share; no globals"
    each(["user-dashboard", "technical-dashboard", "compliance-center"], check)


def test_status_messages_are_announced():
    html = (FRONTEND / "user-dashboard" / "index.html").read_text(encoding="utf-8")
    tag = re.search(r'<[^>]*id="securityStatus"[^>]*>', html).group(0)
    assert 'aria-live="polite"' in tag


def test_markup_is_written_only_through_the_trusted_types_path():
    """Dashboards: innerHTML only inside setHtml() in shared/app.js (html`` with automatic escaping, Trusted
    Types policy "nexguard-html"), enforced by the CSP. The extension builds DOM nodes only.
    Expected: no other HTML sink in any script; the CSP requires Trusted Types with that one policy"""
    sinks = re.compile(r"\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML|document\.write|createContextualFragment")
    scripts = [*FRONTEND.rglob("*.js"), *(ROOT / "browser-extension" / "src").rglob("*.js")]
    offenders = [f"{p.relative_to(ROOT)}:{n}" for p in scripts
                 for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1) if sinks.search(line)]
    assert offenders == ["frontend/shared/app.js:" + str(next(
        n for n, line in enumerate((FRONTEND / "shared" / "app.js").read_text(encoding="utf-8").splitlines(), 1)
        if "el.innerHTML =" in line))]
    main = (ROOT / "backend" / "main.py").read_text(encoding="utf-8")
    assert "\"require-trusted-types-for 'script'\"" in main and '"trusted-types nexguard-html"' in main
