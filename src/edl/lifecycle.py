"""Detection lifecycle, ownership, and review metadata."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from . import config
from .errors import ValidationError
from .loader import load_json, load_mapping

LIFECYCLE_STATES: tuple[str, ...] = (
    "draft",
    "tested",
    "shadow",
    "production",
    "deprecated",
    "retired",
)

TRANSITIONS: dict[str, tuple[str, ...]] = {
    "draft": ("tested", "retired"),
    "tested": ("shadow", "production", "deprecated", "retired"),
    "shadow": ("production", "tested", "deprecated", "retired"),
    "production": ("deprecated", "retired"),
    "deprecated": ("retired", "production"),
    "retired": (),
}

REQUIRED_EVIDENCE: dict[str, tuple[str, ...]] = {
    "draft": (),
    "tested": ("fixtures", "tests", "metrics"),
    "shadow": ("fixtures", "tests", "metrics", "shadow"),
    "production": ("fixtures", "tests", "metrics", "shadow", "holdout", "review"),
    "deprecated": ("fixtures", "tests", "metrics", "deprecation"),
    "retired": ("retirement",),
}

NON_DRAFT_STATES = frozenset(LIFECYCLE_STATES) - {"draft"}
INVESTIGATION_STATES: tuple[str, ...] = (
    "draft",
    "tested",
    "shadow",
    "published",
    "deprecated",
    "retired",
)


@dataclass(frozen=True)
class Owner:
    """One accountable detection owner."""

    id: str
    name: str
    contact: str
    backup: str
    review_cadence_days: int


@dataclass(frozen=True)
class OwnerConfig:
    """Validated ownership configuration."""

    path: Path
    owners: tuple[Owner, ...]

    @property
    def by_id(self) -> dict[str, Owner]:
        return {owner.id: owner for owner in self.owners}


@lru_cache(maxsize=8)
def _load_owners_cached(path: str, mtime_ns: int) -> OwnerConfig:
    target = Path(path)
    data = load_mapping(target)
    schema_path = config.SCHEMAS_DIR / "owners.schema.json"
    schema: Any = load_json(schema_path)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = sorted(
        validator.iter_errors(data), key=lambda error: tuple(str(part) for part in error.path)
    )
    if errors:
        details = "; ".join(error.message for error in errors[:3])
        raise ValidationError(f"{target}: {details}")

    owners: list[Owner] = []
    for item in data["owners"]:
        owners.append(
            Owner(
                id=str(item["id"]),
                name=str(item["name"]),
                contact=str(item["contact"]),
                backup=str(item["backup"]),
                review_cadence_days=int(item["review_cadence_days"]),
            )
        )
    ids = [owner.id for owner in owners]
    if len(ids) != len(set(ids)):
        raise ValidationError(f"{target}: duplicate owner id")
    known = set(ids)
    for owner in owners:
        if owner.backup not in known:
            raise ValidationError(f"{target}: backup owner {owner.backup!r} is not declared")
    return OwnerConfig(path=target, owners=tuple(owners))


def load_owners(path: Path | None = None) -> OwnerConfig:
    """Load and validate the ownership configuration."""
    target = path or config.OWNERS_CONFIG
    try:
        mtime_ns = target.stat().st_mtime_ns
    except OSError as exc:
        raise ValidationError(f"Cannot read owners configuration {target}: {exc}") from exc
    return _load_owners_cached(str(target), mtime_ns)


def owner_ids() -> set[str]:
    """Return declared owner identifiers."""
    return set(load_owners().by_id)


def validate_lifecycle(
    meta: dict[str, Any],
    owner_ids_set: set[str],
    *,
    states: tuple[str, ...] = LIFECYCLE_STATES,
) -> list[str]:
    """Return lifecycle metadata errors for one detection or investigation."""
    errors: list[str] = []
    status = str(meta.get("status", ""))
    if status not in states:
        errors.append(f"unknown lifecycle state: {status!r}")
        return errors

    owner = meta.get("owner")
    if not isinstance(owner, str) or not owner:
        errors.append("owner is missing")
    elif owner not in owner_ids_set:
        errors.append(f"owner {owner!r} is not declared in config/owners.yaml")

    backup = meta.get("backup_owner")
    if status != "draft" and (not isinstance(backup, str) or not backup):
        errors.append("backup_owner is required for non-draft artifacts")
    elif isinstance(backup, str) and backup not in owner_ids_set:
        errors.append(f"backup_owner {backup!r} is not declared in config/owners.yaml")

    review = meta.get("review_date")
    if status != "draft" and (not isinstance(review, str) or not review):
        errors.append("review_date is required for non-draft artifacts")
    elif isinstance(review, str):
        try:
            if date.fromisoformat(review) < date.today():
                errors.append(f"review_date {review} is in the past")
        except ValueError:
            errors.append(f"review_date is not an ISO date: {review!r}")

    if status == "deprecated" and not meta.get("deprecated_reason"):
        errors.append("deprecated artifacts require deprecated_reason")
    if status == "retired":
        if not meta.get("retired_reason"):
            errors.append("retired artifacts require retired_reason")
        if not meta.get("replaced_by"):
            errors.append("retired artifacts require replaced_by")
    return errors


def render_lifecycle_report(root: Path = config.ROOT) -> str:
    """Render a deterministic lifecycle inventory for docs and review."""
    from .artifacts import discover_artifacts

    rows: list[tuple[str, str, str, str, str, str, str]] = []
    for ref in discover_artifacts(root):
        try:
            meta = load_mapping(ref.meta_path)
        except ValidationError:
            continue
        rows.append(
            (
                str(meta.get("id", ref.path.name)),
                ref.kind,
                str(meta.get("status", "unknown")),
                str(meta.get("owner", "unknown")),
                str(meta.get("backup_owner", "unknown")),
                str(meta.get("review_date", "unknown")),
                str(meta.get("version", "unknown")),
            )
        )
    rows.sort()
    lines = [
        "# Lifecycle Inventory",
        "",
        "Generated by `edl lifecycle report`. Do not edit by hand.",
        "",
        "| Artifact | Type | State | Owner | Backup | Review date | Version |",
        "|---|---|---|---|---|---|---|",
    ]
    lines.extend(
        f"| `{row[0]}` | {row[1]} | {row[2]} | {row[3]} | {row[4]} | {row[5]} | {row[6]} |"
        for row in rows
    )
    lines.extend(
        [
            "",
            "## Transition model",
            "",
            "| From | Allowed next states |",
            "|---|---|",
        ]
    )
    lines.extend(
        f"| {state} | {', '.join(TRANSITIONS[state]) or 'none'} |" for state in LIFECYCLE_STATES
    )
    lines.append("")
    return "\n".join(lines)


def write_lifecycle_report(path: Path, root: Path = config.ROOT) -> Path:
    """Write the lifecycle inventory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_lifecycle_report(root), encoding="utf-8")
    return path


def render_codeowners(root: Path = config.ROOT) -> str:
    """Render a CODEOWNERS file from detection metadata and ownership config."""
    from .artifacts import discover_artifacts

    owners = load_owners().by_id
    lines = [
        "# Generated by `edl lifecycle owners`. Do not edit by hand.",
        "",
        "* @detection-engineering",
        "",
    ]
    for ref in discover_artifacts(root):
        try:
            meta = load_mapping(ref.meta_path)
        except ValidationError:
            continue
        owner = str(meta.get("owner", ""))
        if owner not in owners:
            continue
        relative = ref.path.relative_to(root).as_posix()
        lines.append(f"/{relative}/ {owner}")
    lines.append("")
    return "\n".join(lines)


def write_codeowners(root: Path = config.ROOT) -> Path:
    """Write .github/CODEOWNERS."""
    target = root / ".github" / "CODEOWNERS"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_codeowners(root), encoding="utf-8")
    return target
