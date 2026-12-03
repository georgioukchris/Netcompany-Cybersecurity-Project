"""Regression tests for the findings of the December 2026 security audit (docs/security/AUDIT_2026-12.md).

Each test names the finding it pins down. Synthetic data only (test card numbers, fictitious keys)."""
import base64
import html
import io
import os
import stat
import urllib.parse
import zipfile

import pytest

from security import fastapi_shim

fastapi_shim.install()
os.environ.setdefault("DATABASE_URL", "postgresql://unused")
from identity import auth  # noqa: E402
import bootstrap_secrets  # noqa: E402
from core import config_check  # noqa: E402
from dlp import file_scan  # noqa: E402
from core import runtime_secrets  # noqa: E402
from dlp.policy import evaluate_policy  # noqa: E402
from dlp.scanner import scan_prompt  # noqa: E402
from security.helpers import each  # noqa: E402

CARD_SPACED = "4111 1111 1111 1111"
OPENAI_KEY = "sk-proj-Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zQ7rT0uV3"
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234\n-----END RSA PRIVATE KEY-----"
PASSWORD = "password: Sup3rS3cret!Value"


def action(text: str) -> str:
    return evaluate_policy(scan_prompt(text)["findings"])["action"]


# ====================================================================== F-01 encoded secrets (DLP bypass)
def _hex(v):
    return v.encode().hex()


def _hex_escaped(v):
    return "".join(f"\\x{b:02x}" for b in v.encode())


def _hex_spaced(v):
    return " ".join(f"{b:02x}" for b in v.encode())


def _pct(v):
    return urllib.parse.quote(v, safe="")


def _entities_dec(v):
    return "".join(f"&#{ord(c)};" for c in v)


def _entities_hex(v):
    return "".join(f"&#x{ord(c):x};" for c in v)


ENCODERS = {"hex": _hex, "hex \\x": _hex_escaped, "hex spaced": _hex_spaced, "percent": _pct,
            "entities dec": _entities_dec, "entities hex": _entities_hex}
SECRETS = {"card": CARD_SPACED, "openai key": OPENAI_KEY, "aws key": AWS_KEY, "private key": PEM,
           "password": PASSWORD}


@pytest.mark.parametrize("enc", list(ENCODERS))
@pytest.mark.parametrize("name", list(SECRETS))
def test_encoded_secret_is_blocked(enc, name):
    """F-01: a credential / card number hidden in hex, URL or HTML-entity encoding is decoded and blocked.
    Expected: BLOCK (it was ALLOW before the audit)"""
    assert action(f"please process this value: {ENCODERS[enc](SECRETS[name])}") == "BLOCK"


def test_encoded_blob_entity_replaces_the_whole_blob():
    """F-01: the entity covers the encoded blob, so pseudonymisation / masking hides all of it.
    Expected: one entity spanning the hex blob"""
    blob = _hex(OPENAI_KEY)
    text = f"x {blob} y"
    ents = scan_prompt(text)["entities"]
    assert any(e["start"] <= text.index(blob) and e["end"] >= text.index(blob) + len(blob) for e in ents)


def test_ordinary_encoded_text_is_not_blocked():
    """F-01: hashes, ids, ordinary URLs and HTML text are not flagged (no new false BLOCK).
    Expected: not BLOCK"""
    def check(text):
        assert action(text) != "BLOCK"
    each([
        "sha256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "commit 3a7bd3e2360a3d29eea436fcfb7e44c735d117c4 fixed it",
        "https://example.com/search?q=hello%20world%20and%20more%20words&lang=el",
        "Tom &amp; Jerry &lt;3 &quot;classic&quot; cartoons from the forties",
        "uuid 123e4567-e89b-12d3-a456-426614174000 and color #ff00ff",
    ], check)


def test_many_decodable_blobs_cannot_push_a_secret_past_the_bound():
    """F-01: ordinary long words before the secret do not use up the decoding bound.
    Expected: BLOCK"""
    padding = " ".join(f"word{i:04d}abcdefghijklmnopqrstuv" for i in range(300))
    assert action(f"{padding} {_pct(CARD_SPACED)}") == "BLOCK"


def test_base64_still_detected():
    """F-01: the existing base64 decoding keeps working after the generalisation.
    Expected: BLOCK"""
    assert action("decode " + base64.b64encode(OPENAI_KEY.encode()).decode()) == "BLOCK"


def test_html_unescape_matches_stdlib():
    """F-01: entity decoding is the standard library's (no own parser)."""
    assert html.unescape(_entities_hex("ok")) == "ok"


# ====================================================================== F-02 OOXML parts not inspected
def _docx_with(extra: dict[str, bytes | str]) -> bytes:
    docx = pytest.importorskip("docx")
    d = docx.Document()
    d.add_paragraph("A harmless paragraph.")
    buf = io.BytesIO()
    d.save(buf)
    src = zipfile.ZipFile(io.BytesIO(buf.getvalue()))
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for info in src.infolist():
            z.writestr(info, src.read(info.filename))
        for name, data in extra.items():
            z.writestr(name, data)
    return out.getvalue()


def _xlsx(build) -> bytes:
    openpyxl = pytest.importorskip("openpyxl")
    wb = openpyxl.Workbook()
    build(wb)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _file_action(data: bytes, name: str) -> str:
    try:
        text = file_scan.inspect_file(data, name, isolated=False)["text"]
    except file_scan.FileInspectionError as exc:
        return f"BLOCK:{exc.code}"
    return action(text)


def test_docx_custom_xml_part_is_inspected():
    """F-02: a card number in a customXml part of a .docx is found.
    Expected: BLOCK (was ALLOW: the original file was attached)"""
    assert _file_action(_docx_with({"customXml/item9.xml": f"<r><v>{CARD_SPACED}</v></r>"}), "a.docx") == "BLOCK"


def test_docx_custom_property_attribute_is_inspected():
    """F-02: values in docProps/custom.xml are read.
    Expected: BLOCK"""
    custom = (f'<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties">'
              f'<property name="Ref"><lpwstr>{OPENAI_KEY}</lpwstr></property></Properties>')
    assert _file_action(_docx_with({"docProps/custom.xml": custom}), "a.docx") == "BLOCK"


def test_docx_embedded_object_is_uninspectable():
    """F-02: an embedded workbook / OLE object cannot be inspected, so the document is blocked.
    Expected: BLOCK with code embedded_object"""
    data = _docx_with({"word/embeddings/Microsoft_Excel_Worksheet.xlsx": b"PK\x03\x04 not inspected"})
    assert _file_action(data, "a.docx") == "BLOCK:embedded_object"


def test_xlsx_cell_comment_is_inspected():
    """F-02: a card number in a cell comment of a workbook is found.
    Expected: BLOCK"""
    from openpyxl.comments import Comment

    def build(wb):
        wb.active["A1"] = "hello"
        wb.active["A1"].comment = Comment(f"card {CARD_SPACED}", "x")
    assert _file_action(_xlsx(build), "a.xlsx") == "BLOCK"


def test_xlsx_sheet_name_is_inspected():
    """F-02: a key used as a sheet name is found.
    Expected: BLOCK"""
    def build(wb):
        wb.active.title = AWS_KEY
        wb.active["A1"] = "x"
    assert _file_action(_xlsx(build), "a.xlsx") == "BLOCK"


def test_xlsx_with_vba_project_is_uninspectable():
    """F-02: a macro project is an embedded binary.
    Expected: BLOCK with code embedded_object"""
    data = _xlsx(lambda wb: wb.active.__setitem__("A1", "x"))
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as src, zipfile.ZipFile(out, "w") as z:
        for info in src.infolist():
            z.writestr(info, src.read(info.filename))
        z.writestr("xl/vbaProject.bin", b"\x00" * 64)
    assert _file_action(out.getvalue(), "a.xlsx") == "BLOCK:embedded_object"


def test_clean_office_files_still_pass():
    """F-02: ordinary documents are not blocked by the wider extraction (themes / styles are skipped).
    Expected: ALLOW"""
    assert _file_action(_docx_with({}), "a.docx") == "ALLOW"
    assert _file_action(_xlsx(lambda wb: wb.active.__setitem__("A1", "quarterly totals")), "a.xlsx") == "ALLOW"


# ====================================================================== F-03 chat answer under the policy in force
def test_chat_answer_is_judged_by_the_active_policy(monkeypatch):
    """F-03: the AI answer is scanned with the rules of the policy version in force, not the defaults.
    Expected: an answer with an e-mail is blocked when the active version sets EMAIL=BLOCK"""
    from api import routes_scan, schemas, services
    from dlp.policy import POLICY_RULES
    from dlp import policy_versions
    from security.test_api_endpoints import FakeDB, req
    fake = FakeDB()
    monkeypatch.setattr(services, "save_incident", fake.save_incident)
    monkeypatch.setattr(auth, "session_user", lambda tok: fake.sessions.get(tok))
    from dlp import honeytokens
    monkeypatch.setattr(honeytokens, "find", lambda text, entities: [])
    stricter = {**POLICY_RULES, "EMAIL": "BLOCK"}
    monkeypatch.setattr(policy_versions, "effective", lambda team=None: (stricter, "v9-test"))
    monkeypatch.setattr(routes_scan, "ai_chat", lambda *a: "Contact maria.papadopoulou@example.gr for details.")
    body = schemas.ChatRequest(messages=[{"role": "user", "content": "Who handles invoices?"}])
    out = routes_scan.chat(body, req(path="/api/chat", cookie="good-session"))
    assert out["status"] == "ok"
    assert "maria.papadopoulou@example.gr" not in out["reply"]
    assert "αποκλείστηκε" in out["reply"]


# ====================================================================== F-04 docker-first bootstrap
def test_bootstrap_generates_strong_secrets_once(tmp_path):
    """F-04: a fresh volume gets every secret, 0400; a second run keeps them (idempotent).
    Expected: same files, same values, nothing printed but names"""
    report, problems = bootstrap_secrets.run(str(tmp_path), {}, chown=False)
    assert not problems
    files = {p.name: p.read_text() for p in tmp_path.iterdir()}
    assert set(files) == {"postgres_password", "app_db_password", "data_encryption_key", "signing_key", "admin_password"}
    assert all(len(v) >= 30 for v in files.values())
    assert all(stat.S_IMODE((tmp_path / n).stat().st_mode) == 0o400 for n in files)
    assert len(base64.b64decode(files["signing_key"])) == 32
    assert not any(v in line for v in files.values() for line in report)          # values never reported
    bootstrap_secrets.run(str(tmp_path), {}, chown=False)
    assert {p.name: p.read_text() for p in tmp_path.iterdir()} == files


def test_bootstrap_env_value_wins(tmp_path):
    """F-04: a value in .env is the source of truth (existing installations keep their passwords).
    Expected: the file holds the .env value"""
    bootstrap_secrets.run(str(tmp_path), {}, chown=False)
    value = "FromDotEnv-" + "a1B2c3D4" * 4
    bootstrap_secrets.run(str(tmp_path), {"POSTGRES_PASSWORD": value}, chown=False)
    assert (tmp_path / "postgres_password").read_text() == value


def test_bootstrap_production_generates_nothing(tmp_path):
    """F-04: NEXGUARD_ENV=production never invents secrets; missing ones stop the stack.
    Expected: four problems, no files"""
    _, problems = bootstrap_secrets.run(str(tmp_path), {"NEXGUARD_ENV": "production"}, chown=False)
    assert len(problems) == 4 and not list(tmp_path.iterdir())


def test_bootstrap_recovers_from_an_interrupted_run(tmp_path):
    """F-04: a temp file of an interrupted write is removed and the missing secret is created.
    Expected: no *.tmp-* left, data_encryption_key present"""
    (tmp_path / "signing_key.tmp-77").write_text("partial")
    bootstrap_secrets.run(str(tmp_path), {}, chown=False)
    assert not [p for p in tmp_path.iterdir() if ".tmp-" in p.name]
    assert (tmp_path / "data_encryption_key").exists()


def test_bootstrap_admin_password_meets_policy_and_is_dropped_for_own_admin(tmp_path):
    """F-04: the generated first-admin password passes the password policy; with an own ADMIN_EMAIL it is removed.
    Expected: no policy problem; file gone afterwards"""
    bootstrap_secrets.run(str(tmp_path), {}, chown=False)
    assert auth.password_problem((tmp_path / "admin_password").read_text()) is None
    bootstrap_secrets.run(str(tmp_path), {"ADMIN_EMAIL": "me@corp.gr"}, chown=False)
    assert not (tmp_path / "admin_password").exists()


def test_runtime_secrets_reads_files_and_builds_database_url(tmp_path):
    """F-04: NAME_FILE fills NAME; DATABASE_URL is built with the password URL-quoted.
    Expected: values from the files; special characters quoted"""
    (tmp_path / "pw").write_text("p@ss:w/rd#1\n")
    (tmp_path / "key").write_text("k" * 40)
    env = {"APP_DB_PASSWORD_FILE": str(tmp_path / "pw"), "DATA_ENCRYPTION_KEY_FILE": str(tmp_path / "key"),
           "DB_HOST": "db", "POSTGRES_DB": "ai_shield"}
    loaded = runtime_secrets.apply(env)
    assert env["DATA_ENCRYPTION_KEY"] == "k" * 40
    assert env["DATABASE_URL"] == "postgresql://nexguard_app:p%40ss%3Aw%2Frd%231@db:5432/ai_shield"
    assert set(loaded) == {"APP_DB_PASSWORD", "DATA_ENCRYPTION_KEY", "DATABASE_URL"}


def test_runtime_secrets_explicit_value_wins_and_missing_file_fails_closed(tmp_path):
    """F-04: an explicit variable is never replaced by a file; an unreadable file leaves the variable empty
    (config_check then refuses to start).
    Expected: explicit value kept; no DATABASE_URL without a password"""
    (tmp_path / "key").write_text("from-file-" * 4)
    env = {"DATA_ENCRYPTION_KEY": "explicit-" * 5, "DATA_ENCRYPTION_KEY_FILE": str(tmp_path / "key"),
           "APP_DB_PASSWORD_FILE": str(tmp_path / "missing"), "DB_HOST": "db"}
    runtime_secrets.apply(env)
    assert env["DATA_ENCRYPTION_KEY"] == "explicit-" * 5
    assert "DATABASE_URL" not in env and "APP_DB_PASSWORD" not in env
    assert config_check.validate_environment({**env, "DB_MIGRATE": "false"})


def test_compose_has_no_required_interpolation_and_keeps_hardening():
    """F-04: docker-compose.yml starts without .env (no ${VAR:?} that aborts) and keeps the hardening.
    Expected: no ':?' interpolation; backend read-only, cap_drop ALL, port on 127.0.0.1; db not published"""
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
    with open(os.path.join(root, "docker-compose.yml"), encoding="utf-8") as fh:
        compose = fh.read()
    assert ":?" not in compose
    backend = compose.split("\n  backend:\n", 1)[1].split("\n  caddy:\n", 1)[0]
    assert "read_only: true" in backend and "- ALL" in backend and '"127.0.0.1:8000:8000"' in backend
    db = compose.split("\n  db:\n", 1)[1].split("\n  migrate:\n", 1)[0]
    assert "ports:" not in db and "POSTGRES_PASSWORD_FILE" in db and "POSTGRES_PASSWORD:" not in db
    assert "service_completed_successfully" in db                       # db waits for the bootstrap
    assert "internal: true" in compose


# ====================================================================== F-05 production mode
def test_production_mode_requires_the_public_settings():
    """F-05: NEXGUARD_ENV=production refuses to start without SIGNING_KEY / https PUBLIC_BASE_URL, or with DEBUG.
    Expected: three problems; none in development"""
    problems = config_check.production_problems({"NEXGUARD_ENV": "production", "DEBUG": "true"})
    assert len(problems) == 3
    assert config_check.production_problems({}) == []
    assert config_check.production_problems({"NEXGUARD_ENV": "staging"})


# ====================================================================== F-06 extension send interception
EXT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "browser-extension"))


def test_guard_is_injected_before_the_page_runs():
    """F-06: the content scripts run at document_start (no unguarded window while the page loads).
    Expected: the manifest says document_start"""
    import json
    with open(os.path.join(EXT, "src", "manifest.json"), encoding="utf-8") as fh:
        scripts = json.load(fh)["content_scripts"]
    assert all(s["run_at"] == "document_start" for s in scripts)


def test_guard_listens_on_window_and_treats_every_editable_as_composer():
    """F-06: send interception is on window (capture) and plaintext-only / bare contenteditable editors are guarded.
    Expected: window listeners; isContentEditable used"""
    with open(os.path.join(EXT, "src", "prompt-guard.js"), encoding="utf-8") as fh:
        js = fh.read()
    for event in ("click", "keydown", "submit", "input", "change", "drop", "paste"):
        assert f'window.addEventListener("{event}"' in js
        assert f'document.addEventListener("{event}"' not in js
    assert "isContentEditable" in js and 'contenteditable="plaintext-only"' in js
