"""Package boundaries of the backend (docs/architecture.md). Each rule is checked on the import statements of
every module, lazy imports included, so a new dependency in the wrong direction fails here and not in review.

  api/, main.py      HTTP: the only code that may import FastAPI / Starlette
  dlp/               detection, policy, files: may use core/ and observability/ only (testable without a server)
  identity/          sessions, MFA, installs, signatures
  observability/     audit ledger, security events, alerts, metrics
  core/              database, shared state, limits, encryption, secrets, start-up checks, retention
  compliance/        Compliance Center engine; routes in api/compliance/
"""
import ast
from pathlib import Path

from security.helpers import each

BACKEND = Path(__file__).resolve().parents[2]
PACKAGES = ("dlp", "identity", "observability", "core", "compliance", "ai")
HTTP = {"fastapi", "starlette", "uvicorn"}


def imports_of(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            found.add(node.module.split(".")[0])
    return found


def modules(package: str) -> list[Path]:
    return sorted((BACKEND / package).rglob("*.py"))


def test_no_module_is_left_loose_in_the_backend_root():
    """Expected: the root holds only entry points (the app, CLIs, the extension builder, the version)"""
    loose = {p.name for p in BACKEND.glob("*.py")}
    assert loose <= {"main.py", "version.py", "manage_users.py", "bootstrap_secrets.py", "extension_build.py"}


def test_only_the_http_layer_imports_the_web_framework():
    """Expected: no FastAPI / Starlette import outside api/ and main.py"""
    def check(package):
        assert {str(p.relative_to(BACKEND)): imports_of(p) & HTTP for p in modules(package) if imports_of(p) & HTTP} == {}
    each(PACKAGES, check)


def test_nothing_below_the_http_layer_imports_it():
    """Expected: api/ depends on the engines, never the reverse"""
    def check(package):
        assert [str(p.relative_to(BACKEND)) for p in modules(package) if {"api", "main"} & imports_of(p)] == []
    each(PACKAGES, check)


def test_dlp_depends_only_on_core_and_observability():
    """Expected: the DLP engine never reaches into identity, compliance or the AI gateway"""
    banned = {"identity", "compliance", "ai"}
    assert {str(p.relative_to(BACKEND)): sorted(imports_of(p) & banned)
            for p in modules("dlp") if imports_of(p) & banned} == {}


def test_every_package_documents_its_purpose():
    """Expected: each package's __init__ says what belongs in it"""
    for package in (*PACKAGES, "api"):
        init = BACKEND / package / "__init__.py"
        assert init.is_file() and ast.get_docstring(ast.parse(init.read_text(encoding="utf-8"))), package
