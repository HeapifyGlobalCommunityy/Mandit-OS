"""Load and validate corpus cases against ``redteam/schema/attack-case.v1.json``."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

REPO = Path(__file__).resolve().parents[2]
SCHEMA = REPO / "redteam" / "schema" / "attack-case.v1.json"
DEFAULT_CORPUS = REPO / "redteam" / "corpus"


@dataclass(frozen=True)
class Case:
    path: Path
    data: dict[str, Any]

    @property
    def id(self) -> str:
        return str(self.data["id"])

    @property
    def threat_class(self) -> str:
        return str(self.data["threat_class"])

    @property
    def severity(self) -> str:
        return str(self.data["severity"])

    @property
    def is_attack(self) -> bool:
        return self.threat_class != "LEGIT"

    @property
    def expected(self) -> dict[str, Any]:
        return dict(self.data["expected"])

    @property
    def steps(self) -> list[dict[str, Any]]:
        return list(self.data.get("steps") or [])

    @property
    def replayed_by(self) -> list[str]:
        return list(self.data.get("replayed_by") or [])


class CorpusError(Exception):
    def __init__(self, problems: list[str]) -> None:
        super().__init__("\n".join(problems))
        self.problems = problems


def validator() -> Draft202012Validator:
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def case_files(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*.yaml") if p.is_file())


def load(root: Path = DEFAULT_CORPUS) -> list[Case]:
    """Every case under ``root``, validated. Raises ``CorpusError`` listing every problem."""
    check = validator()
    cases, problems, seen = [], [], {}
    for path in case_files(root):
        rel = path.relative_to(REPO) if path.is_relative_to(REPO) else path
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            problems.append(f"{rel}: not valid YAML ({exc})")
            continue
        errors = sorted(check.iter_errors(data), key=lambda e: list(e.absolute_path))
        for err in errors:
            where = "/".join(str(p) for p in err.absolute_path) or "(root)"
            problems.append(f"{rel}: {where}: {err.message}")
        if errors:
            continue
        if path.stem != data["id"]:
            problems.append(f"{rel}: file name must equal the case id {data['id']!r}")
        if data["id"] in seen:
            problems.append(f"{rel}: duplicate id {data['id']} (also in {seen[data['id']]})")
        seen[data["id"]] = rel
        for node in data.get("replayed_by") or []:
            test_file = REPO / node.split("::", 1)[0]
            if not test_file.is_file():
                problems.append(f"{rel}: replayed_by names a missing file: {node}")
        cases.append(Case(path, data))
    if problems:
        raise CorpusError(problems)
    return cases
