"""Framework, requirement and control registries.

* Frameworks: one module per regulation in compliance/frameworks/ (listed in FRAMEWORK_MODULES), each
  exposing FRAMEWORK (model.Framework). Adding a regulation = a module + a catalogue file + one name here.
* Requirements: compliance/catalog/<framework>.json, versioned, with official source, dates and the
  applicability condition of each requirement. They are data: a legal update is a catalogue change that
  goes through review (compliance_catalog_reviews), never a code change.
* Controls: compliance/catalog/controls.json. A control lists the requirements it serves; the mapping in
  the other direction is derived here (one source of truth, no drift).

load() validates everything at start-up and fails loudly on an inconsistent catalogue.
"""
from __future__ import annotations

import hashlib
import importlib
import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from compliance import conditions
from compliance.model import RISK_LEVELS, Framework, RegisterSpec

CATALOG_DIR = Path(__file__).resolve().parent / "catalog"
FRAMEWORK_MODULES = ("gdpr", "gr_employee_privacy", "eprivacy", "nis2", "ai_act", "cra", "dora")
REQUIREMENT_KEYS = {"id", "article", "title", "description", "source", "effective_date", "application_date",
                    "version"}
_ID = re.compile(r"^[A-Z0-9][A-Z0-9_.-]{1,59}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class CatalogError(ValueError):
    pass


@dataclass(frozen=True)
class Catalog:
    framework: str
    version: str
    checksum: str
    review_status: str
    prepared_by: str
    published: str
    requirements: tuple[dict[str, Any], ...]
    sources: dict[str, str]
    note: str


@dataclass(frozen=True)
class Registry:
    frameworks: dict[str, Framework]
    catalogs: dict[str, Catalog]
    requirements: dict[str, dict[str, Any]]          # id -> requirement (+ "framework", "controls")
    controls: dict[str, dict[str, Any]]              # id -> control
    registers: dict[str, RegisterSpec]
    controls_version: str

    def requirements_of(self, framework: str) -> list[dict[str, Any]]:
        return [r for r in self.requirements.values() if r["framework"] == framework]

    def fact_specs(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for fw in self.frameworks.values():
            for f in fw.facts:
                out.setdefault(f.id, f)
        return out

    def fact_labels(self) -> dict[str, str]:
        return {k: v.label for k, v in self.fact_specs().items()}


def _read_json(path: Path) -> tuple[dict[str, Any], str]:
    raw = path.read_bytes()
    return json.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest()


def _check_requirement(req: dict[str, Any], framework: str) -> None:
    missing = REQUIREMENT_KEYS - req.keys()
    if missing:
        raise CatalogError(f"{framework}: requirement {req.get('id')} lacks {sorted(missing)}")
    if not _ID.match(req["id"]):
        raise CatalogError(f"{framework}: bad requirement id {req['id']!r}")
    for key in ("effective_date", "application_date", "publication_date"):
        if req.get(key) is not None and not _DATE.match(str(req[key])):
            raise CatalogError(f"{framework}: {req['id']} {key} must be YYYY-MM-DD")
    if not str(req["source"]).startswith("https://"):
        raise CatalogError(f"{framework}: {req['id']} needs an https official source")
    if req.get("risk") is not None and req["risk"] not in RISK_LEVELS:
        raise CatalogError(f"{framework}: {req['id']} risk must be one of {RISK_LEVELS}")
    if "applies_if" in req:
        conditions.evaluate(req["applies_if"], {})          # syntax check (unknown facts are fine)


def _load_frameworks(module_names: tuple[str, ...]) -> dict[str, Framework]:
    frameworks: dict[str, Framework] = {}
    for name in module_names:
        fw = importlib.import_module(f"compliance.frameworks.{name}").FRAMEWORK
        if fw.id in frameworks:
            raise CatalogError(f"duplicate framework {fw.id}")
        frameworks[fw.id] = fw
    return frameworks


def _load_catalogs(frameworks, catalog_dir: Path) -> tuple[dict[str, Catalog], dict[str, dict[str, Any]]]:
    catalogs: dict[str, Catalog] = {}
    requirements: dict[str, dict[str, Any]] = {}
    for fw_id in frameworks:
        data, checksum = _read_json(catalog_dir / f"{fw_id}.json")
        if data.get("framework") != fw_id:
            raise CatalogError(f"catalog/{fw_id}.json declares framework {data.get('framework')!r}")
        for req in data["requirements"]:
            _check_requirement(req, fw_id)
            if req["id"] in requirements:
                raise CatalogError(f"duplicate requirement id {req['id']}")
            requirements[req["id"]] = {**req, "framework": fw_id, "controls": []}
        catalogs[fw_id] = Catalog(fw_id, str(data["version"]), checksum, data.get("review_status", "draft"),
                                  data.get("prepared_by", ""), data.get("published", ""),
                                  tuple(data["requirements"]), dict(data.get("sources", {})), data.get("note", ""))
    return catalogs, requirements


def _load_controls(catalog_dir: Path, requirements: dict[str, dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], str]:
    """controls.json; each control is linked back into the requirements it supports."""
    controls_data, _ = _read_json(catalog_dir / "controls.json")
    controls: dict[str, dict[str, Any]] = {}
    for ctl in controls_data["controls"]:
        if ctl["id"] in controls:
            raise CatalogError(f"duplicate control {ctl['id']}")
        unknown = [r for r in ctl["requirements"] if r not in requirements]
        if unknown:
            raise CatalogError(f"control {ctl['id']} maps unknown requirements {unknown}")
        controls[ctl["id"]] = ctl
        for rid in ctl["requirements"]:
            requirements[rid]["controls"].append(ctl["id"])
    return controls, str(controls_data["version"])


def _check_registers_and_dependencies(frameworks, requirements) -> dict[str, RegisterSpec]:
    registers: dict[str, RegisterSpec] = {}
    for fw in frameworks.values():
        for reg in fw.registers:
            if reg.id in registers:
                raise CatalogError(f"duplicate register {reg.id}")
            unknown = [r for r in reg.requirements if r not in requirements]
            if unknown:
                raise CatalogError(f"register {reg.id} references unknown requirements {unknown}")
            registers[reg.id] = reg
    for fw in frameworks.values():
        conditions.evaluate(fw.applicability, {})
        for dep in fw.depends_on:
            if dep not in frameworks:
                raise CatalogError(f"{fw.id} depends on unknown framework {dep}")
    return registers


def build(module_names: tuple[str, ...] = FRAMEWORK_MODULES, catalog_dir: Path = CATALOG_DIR) -> Registry:
    """Load and cross-check everything; any inconsistency is a CatalogError at start-up, never at runtime."""
    frameworks = _load_frameworks(module_names)
    catalogs, requirements = _load_catalogs(frameworks, catalog_dir)
    controls, controls_version = _load_controls(catalog_dir, requirements)
    registers = _check_registers_and_dependencies(frameworks, requirements)
    return Registry(frameworks, catalogs, requirements, controls, registers, controls_version)


@lru_cache(maxsize=1)
def load() -> Registry:
    return build()
