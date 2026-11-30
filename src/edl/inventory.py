"""Canonical detection inventory semantics."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import config
from .artifacts import discover_artifacts
from .errors import ValidationError
from .loader import load_mapping

ACTIVE_STATUSES = frozenset({"tested", "shadow", "production"})
NON_ACTIVE_STATUSES = frozenset({"draft", "deprecated"})
MAX_ACTIVE_DETECTIONS = 55


@dataclass(frozen=True)
class DetectionRecord:
    id: str
    domain: str
    status: str
    promotion_state: str
    deployment_state: str
    version: str
    owner: str
    review_date: str
    path: Path

    @property
    def active(self) -> bool:
        return self.status in ACTIVE_STATUSES

    @property
    def non_retired(self) -> bool:
        return self.status != "retired"


@dataclass(frozen=True)
class Inventory:
    records: tuple[DetectionRecord, ...]
    templates: int
    retired: int

    @property
    def active(self) -> tuple[DetectionRecord, ...]:
        return tuple(record for record in self.records if record.active)

    @property
    def non_retired(self) -> tuple[DetectionRecord, ...]:
        return tuple(record for record in self.records if record.non_retired)

    @property
    def by_id(self) -> dict[str, DetectionRecord]:
        return {record.id: record for record in self.records}

    @property
    def active_ids(self) -> set[str]:
        return {record.id for record in self.active}

    def by_domain(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for record in self.active:
            counts[record.domain] = counts.get(record.domain, 0) + 1
        return dict(sorted(counts.items()))

    def counts(self) -> dict[str, Any]:
        statuses: dict[str, int] = {}
        for record in self.records:
            statuses[record.status] = statuses.get(record.status, 0) + 1
        return {
            "active": len(self.active),
            "tested": statuses.get("tested", 0),
            "shadow": statuses.get("shadow", 0),
            "lab_promoted": statuses.get("production", 0),
            "production_status": statuses.get("production", 0),
            "draft": statuses.get("draft", 0),
            "deprecated": statuses.get("deprecated", 0),
            "retired": self.retired,
            "templates": self.templates,
            "non_retired": len(self.non_retired),
            "total_packages": len(self.records) + self.templates + self.retired,
            "by_domain_active": self.by_domain(),
        }


def load_inventory(root: Path = config.ROOT) -> Inventory:
    """Load every detection package and apply canonical lifecycle semantics."""
    records: list[DetectionRecord] = []
    templates = 0
    retired = 0
    for ref in discover_artifacts(root):
        if ref.kind != "detection":
            continue
        if "_template" in ref.path.parts:
            templates += 1
            continue
        meta = load_mapping(ref.meta_path)
        status = str(meta.get("status", ""))
        if status == "retired":
            retired += 1
        promotion_state = {
            "production": "lab_promoted",
            "shadow": "shadow",
            "tested": "tested",
            "draft": "draft",
            "deprecated": "deprecated",
            "retired": "retired",
        }.get(status, "unknown")
        records.append(
            DetectionRecord(
                id=str(meta.get("id", ref.path.name)),
                domain=str(meta.get("domain", "")),
                status=status,
                promotion_state=promotion_state,
                deployment_state="not_deployed",
                version=str(meta.get("version", "")),
                owner=str(meta.get("owner", "")),
                review_date=str(meta.get("review_date", "")),
                path=ref.path,
            )
        )
    ids = [record.id for record in records]
    if len(ids) != len(set(ids)):
        raise ValidationError("duplicate detection id in inventory")
    return Inventory(
        records=tuple(sorted(records, key=lambda item: item.id)),
        templates=templates,
        retired=retired,
    )


def validate_inventory(inventory: Inventory) -> list[str]:
    """Return canonical inventory violations."""
    errors: list[str] = []
    if len(inventory.non_retired) > MAX_ACTIVE_DETECTIONS:
        errors.append(
            f"non-retired detection inventory is {len(inventory.non_retired)}, "
            f"above the {MAX_ACTIVE_DETECTIONS} ceiling"
        )
    for record in inventory.records:
        if record.status not in ACTIVE_STATUSES | NON_ACTIVE_STATUSES | {"retired"}:
            errors.append(f"{record.id}: unknown lifecycle status {record.status!r}")
        if record.status != "retired" and not record.domain:
            errors.append(f"{record.id}: active record has no domain")
    return errors
