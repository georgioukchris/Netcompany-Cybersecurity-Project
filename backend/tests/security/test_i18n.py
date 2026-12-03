"""Every visible text of the front-end lives in frontend/shared/i18n/<lang>.json.

- every data-i18n / data-i18n-attr key and every literal t("…") / tn("…") key exists in el.json;
- the HTML pages carry no visible text of their own (only <title>/<meta description>, kept for
  crawlers and equal to the catalog);
- JavaScript has no Greek UI strings: they are catalog entries;
- every catalog is valid, has the same keys as el.json and the same {placeholders};
- no catalog entry contains markup (texts are always inserted as text);
- every catalog entry is used: by a page, a script or the backend, literally or through one of the
  DYNAMIC_PREFIXES (keys built from server values), so texts of removed features do not pile up.
"""
import json
import re
from html.parser import HTMLParser
from pathlib import Path

from security.helpers import each

ROOT = Path(__file__).resolve().parents[3]
FRONTEND = ROOT / "frontend"
I18N = FRONTEND / "shared" / "i18n"
EL = json.loads((I18N / "el.json").read_text(encoding="utf-8"))
PAGES = sorted([*FRONTEND.glob("*/index.html"), *FRONTEND.glob("*/404.html")])
SCRIPTS = sorted(p for p in FRONTEND.rglob("*.js"))
CATALOGS = sorted(I18N.glob("*.json"))
LETTER = re.compile(r"[A-Za-zΑ-Ωα-ωΆ-ώ]")
GREEK = re.compile(r"[Α-Ωα-ωΆ-ώ]")
# keys built at run time from server values (status, category …): prefixes, checked with has()
DYNAMIC_PREFIXES = ("admin.cat.", "admin.window.", "admin.bucket.", "admin.status.", "admin.action.",
                    "admin.users.status.", "admin.users.act.", "admin.users.confirm_", "admin.users.btn_",
                    "admin.incidents.new_", "admin.incidents.count_", "admin.case.", "admin.users.", "admin.intel.th_",
                    "compliance.status.", "compliance.risk.", "compliance.decision.", "compliance.pending.",
                    "compliance.verification.", "admin.pv.state.", "admin.pv.confirm_", "admin.redirect.mode.",
                    "admin.alerts.channel.", "admin.honey.type.")

rel = lambda p: p.relative_to(ROOT).as_posix()  # noqa: E731


class Collect(HTMLParser):
    def __init__(self):
        super().__init__()
        self.keys, self.text, self.stack = set(), [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "data-i18n" in a:
            self.keys.add(a["data-i18n"])
        for pair in (a.get("data-i18n-attr") or "").split(";"):
            if ":" in pair:
                self.keys.add(pair.split(":", 1)[1])
        if tag not in ("meta", "link", "img", "input", "br", "hr"):
            self.stack.append(tag)

    def handle_endtag(self, tag):
        while self.stack and self.stack.pop() != tag:
            pass

    def handle_data(self, data):
        if LETTER.search(data) and not set(self.stack) & {"script", "style", "svg", "title"}:
            self.text.append(data.strip())


def js_code(path):
    """Source without comments (good enough for our files: no // inside strings except URLs)."""
    s = path.read_text(encoding="utf-8")
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    return re.sub(r"(?<![:\"'`])//.*", "", s)


def test_html_keys_exist_and_no_text_is_left_in_html():
    def check(path):
        c = Collect()
        c.feed(path.read_text(encoding="utf-8"))
        assert c.keys, "page not translated"
        assert sorted(c.keys - EL.keys()) == []
        assert c.text == [], f"text outside the catalog: {c.text[:5]}"
    each(PAGES, check)


def test_crawler_title_matches_catalog():
    def check(path):
        m = re.search(r'<title data-i18n="([^"]+)">([^<]*)</title>', path.read_text(encoding="utf-8"))
        assert m and EL[m.group(1)] == m.group(2)
    each(PAGES, check)


def test_js_keys_exist_and_no_greek_ui_strings():
    def check(path):
        code = js_code(path)
        for key in re.findall(r"\b(?:t|tn|has)\(\s*\"([a-z]+\.[\w.]+)\"", code):
            if path.name != "i18n.js":
                assert key in EL or (f"{key}_one" in EL and f"{key}_other" in EL), key
        assert not GREEK.search(code), f"Greek text in code: move it to el.json ({GREEK.search(code).group(0)}…)"
    each(SCRIPTS, check)


def test_dynamic_keys_used_by_the_code_exist():
    must = [f"admin.cat.{k}" for k in ("PERSONAL", "FINANCIAL", "CREDENTIALS", "BUSINESS", "MEDICAL", "THREAT")]
    must += [f"admin.window.{h}" for h in (1, 24, 168)] + [f"admin.bucket.{s}" for s in (300, 3600, 86400)]
    must += [f"admin.status.{s}" for s in ("OPEN", "ACKNOWLEDGED", "INVESTIGATING", "RESOLVED")]
    must += [f"admin.users.confirm_{a}{x}" for a in ("disable", "delete") for x in ("", "_title")]
    must += [f"admin.users.btn_{a}" for a in ("disable", "delete")]
    assert [k for k in must if k not in EL] == []
    for prefix in ("admin.incidents.new", "admin.incidents.count"):
        assert f"{prefix}_one" in EL and f"{prefix}_other" in EL


def test_html_options_with_windows_match_catalog():
    html = (FRONTEND / "technical-dashboard" / "index.html").read_text(encoding="utf-8")
    for hours in re.findall(r'data-hours="(\d+)"', html):
        assert f"admin.window.{hours}" in EL


def test_catalogs_are_complete_and_consistent():
    def check(catalog):
        data = json.loads(catalog.read_text(encoding="utf-8"))
        assert data.keys() == EL.keys(), f"{rel(catalog)}: keys differ from el.json"
        for key, text in data.items():
            assert isinstance(text, str) and text.strip(), key
            assert sorted(re.findall(r"\{\w+\}", text)) == sorted(re.findall(r"\{\w+\}", EL[key])), f"{key}: placeholders differ"
            assert not re.search(r"<[a-zA-Z/]", text), f"{key}: no markup in catalog texts"
    each(CATALOGS, check)


def test_every_catalog_key_is_used():
    """Expected: no entry that nothing shows (left over from a removed or renamed feature)"""
    backend = ROOT / "backend"
    code = "\n".join(p.read_text(encoding="utf-8") for p in [*PAGES, *SCRIPTS])
    code += "\n".join(p.read_text(encoding="utf-8") for p in backend.rglob("*.py") if "tests" not in p.parts)
    unused = [k for k in EL if k not in code and not k.startswith(DYNAMIC_PREFIXES)]
    assert unused == []
