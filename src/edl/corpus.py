"""Corpus taxonomy, identity, and integrity checks.

The repository uses several synthetic corpora with different evaluation roles.
Keeping those roles explicit prevents authoring fixtures or author-visible
holdouts from being described as independent, blinded, or unseen evidence.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from jsonschema import Draft202012Validator, FormatChecker

from . import config
from .errors import ValidationError
from .loader import load_json, load_mapping

CorpusClass = Literal[
    "authoring",
    "regression",
    "synthetic_evaluation",
    "independent_evaluation",
    "unseen_evaluation",
    "scenario",
    "counterfactual",
    "authority_scenario",
]
CorpusStatus = Literal["available", "not_executed", "external_blocked"]

CORPUS_CLASSES: tuple[str, ...] = (
    "authoring",
    "regression",
    "synthetic_evaluation",
    "independent_evaluation",
    "unseen_evaluation",
    "scenario",
    "counterfactual",
    "authority_scenario",
)
CORPUS_STATUSES: tuple[str, ...] = ("available", "not_executed", "external_blocked")


@dataclass(frozen=True)
class CorpusEntry:
    id: str
    corpus_class: CorpusClass
    version: str
    status: CorpusStatus
    paths: tuple[str, ...]
    patterns: tuple[str, ...]
    sha256: str | None
    provenance: str
    independent: bool
    description: str
    reason: str | None = None


def corpus_manifest_path(root: Path = config.ROOT) -> Path:
    return root / "lab" / "datasets" / "corpus.yaml"


EXCLUDED_PARTS = frozenset({"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"})


def _path_digest(
    root: Path,
    paths: tuple[str, ...],
    patterns: tuple[str, ...] = (),
) -> str:
    digest = hashlib.sha256()
    files: list[Path] = []
    if patterns:
        for pattern in patterns:
            files.extend(path for path in root.glob(pattern) if path.is_file())
    else:
        for relative in paths:
            path = root / relative
            if path.is_file():
                files.append(path)
            elif path.is_dir():
                files.extend(item for item in path.rglob("*") if item.is_file())
            else:
                raise ValidationError(f"Corpus path does not exist: {relative}")
    files = [
        path
        for path in files
        if not EXCLUDED_PARTS.intersection(path.parts) and path.suffix != ".pyc"
    ]
    for path in sorted(set(files)):
        digest.update(path.relative_to(root).as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def load_corpus_manifest(root: Path = config.ROOT) -> tuple[CorpusEntry, ...]:
    path = corpus_manifest_path(root)
    if not path.is_file():
        raise ValidationError(f"Corpus manifest is missing: {path}")
    data = load_mapping(path)
    schema_path = config.SCHEMAS_DIR / "corpus-manifest.schema.json"
    if schema_path.is_file():
        schema = load_json(schema_path)
        validator = Draft202012Validator(schema, format_checker=FormatChecker())
        errors = sorted(
            validator.iter_errors(data),
            key=lambda error: tuple(str(part) for part in error.path),
        )
        if errors:
            details = "; ".join(error.message for error in errors[:3])
            raise ValidationError(f"{path}: {details}")
    entries: list[CorpusEntry] = []
    for item in data["corpora"]:
        entries.append(
            CorpusEntry(
                id=str(item["id"]),
                corpus_class=str(item["class"]),  # type: ignore[arg-type]
                version=str(item["version"]),
                status=str(item.get("status", "available")),  # type: ignore[arg-type]
                paths=tuple(str(value) for value in item.get("paths", [])),
                patterns=tuple(str(value) for value in item.get("patterns", [])),
                sha256=(str(item["sha256"]) if item.get("sha256") else None),
                provenance=str(item["provenance"]),
                independent=bool(item["independent"]),
                description=str(item["description"]),
                reason=(str(item["reason"]) if item.get("reason") else None),
            )
        )
    return tuple(entries)


def verify_corpus_manifest(root: Path = config.ROOT) -> list[str]:
    errors: list[str] = []
    try:
        entries = load_corpus_manifest(root)
    except ValidationError as exc:
        return [str(exc)]
    seen: set[str] = set()
    for entry in entries:
        if entry.id in seen:
            errors.append(f"duplicate corpus id: {entry.id}")
        seen.add(entry.id)
        if entry.status != "available":
            if not entry.reason:
                errors.append(f"{entry.id}: a non-available corpus needs a reason")
            if entry.sha256:
                errors.append(f"{entry.id}: a non-available corpus must not claim a digest")
            continue
        if (
            entry.corpus_class in {"independent_evaluation", "unseen_evaluation"}
            and entry.independent
        ):
            errors.append(
                f"{entry.id}: independently authored or unseen corpora require external evidence"
            )
        if not entry.paths:
            errors.append(f"{entry.id}: an available corpus needs at least one path")
            continue
        try:
            actual = _path_digest(root, entry.paths, entry.patterns)
        except ValidationError as exc:
            errors.append(f"{entry.id}: {exc}")
            continue
        if entry.sha256 != actual:
            errors.append(f"{entry.id}: digest mismatch, expected {entry.sha256}, found {actual}")
    return errors


def corpus_class_counts(root: Path = config.ROOT) -> dict[str, int]:
    counts = {name: 0 for name in CORPUS_CLASSES}
    for entry in load_corpus_manifest(root):
        counts[entry.corpus_class] = counts.get(entry.corpus_class, 0) + 1
    return counts


def corpus_summary(root: Path = config.ROOT) -> dict[str, Any]:
    entries = load_corpus_manifest(root)
    return {
        "corpora": len(entries),
        "classes": corpus_class_counts(root),
        "available": sum(entry.status == "available" for entry in entries),
        "not_executed": sum(entry.status == "not_executed" for entry in entries),
        "external_blocked": sum(entry.status == "external_blocked" for entry in entries),
        "independent": sum(entry.independent for entry in entries),
    }
