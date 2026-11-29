"""Replay shadow evidence and detection promotion or rollback."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from . import config
from .artifacts import discover_artifacts
from .detection import run_detection
from .errors import DetectionError
from .holdout import holdout_path, run_holdout
from .loader import load_json, load_mapping
from .mutations import run_mutations


@dataclass(frozen=True)
class ShadowResult:
    detection_id: str
    passed: bool
    detection_passed: bool
    holdout_passed: bool
    mutations_passed: bool
    detail: str


def shadow_dir(root: Path = config.ROOT) -> Path:
    return root / "reports" / "shadow"


def _detection_path(detection_id: str, root: Path) -> Path:
    for ref in discover_artifacts(root):
        if ref.kind != "detection":
            continue
        meta = load_mapping(ref.meta_path)
        if meta.get("id") == detection_id:
            return ref.path
    raise DetectionError(f"Detection not found: {detection_id}")


def _audit(root: Path, payload: dict[str, object]) -> None:
    directory = shadow_dir(root)
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / "audit.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, sort_keys=True) + "\n")


def run_shadow(
    detection_id: str,
    *,
    root: Path = config.ROOT,
) -> ShadowResult:
    """Run fixture replay, holdout, and mutations before promotion."""
    detection = run_detection(_detection_path(detection_id, root), root=root, latency_runs=1)
    holdout_ok = False
    holdout_detail = "no holdout"
    if holdout_path(detection_id, root).exists():
        holdout = run_holdout(detection_id, root=root)
        holdout_ok = holdout.passed
        holdout_detail = f"holdout FN={holdout.false_negatives} FP={holdout.false_positives}"
    mutations = run_mutations(detection_id, root=root)
    mutations_ok = all(result.passed or not result.applicable for result in mutations)
    passed = detection.passed and holdout_ok and mutations_ok
    detail = (
        f"fixtures={detection.passed}; {holdout_detail}; "
        f"mutations={sum(result.passed for result in mutations)}/{len(mutations)}"
    )
    result = ShadowResult(
        detection_id=detection_id,
        passed=passed,
        detection_passed=detection.passed,
        holdout_passed=holdout_ok,
        mutations_passed=mutations_ok,
        detail=detail,
    )
    directory = shadow_dir(root)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{detection_id.lower()}.json").write_text(
        json.dumps(result.__dict__, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    _audit(
        root,
        {
            "event": "shadow.run",
            "detection_id": detection_id,
            "passed": passed,
            "at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        },
    )
    return result


def _set_status(path: Path, status: str) -> None:
    text = (path / "meta.yaml").read_text(encoding="utf-8")
    updated, count = re.subn(r"^status:\s*\S+\s*$", f"status: {status}", text, count=1, flags=re.M)
    if count != 1:
        raise DetectionError(f"{path}: could not update status")
    (path / "meta.yaml").write_text(updated, encoding="utf-8")


def promote(detection_id: str, *, root: Path = config.ROOT) -> ShadowResult:
    """Promote a detection after a passing shadow run and quality evidence."""
    path = _detection_path(detection_id, root)
    meta = load_mapping(path / "meta.yaml")
    metrics = load_json(path / "metrics.json")
    if not isinstance(metrics, dict):
        raise DetectionError(f"{path}: metrics must be an object")
    required = ("prevalence_assumption", "confidence_intervals", "holdout_size", "mutation_cases")
    missing = [key for key in required if key not in metrics]
    if missing:
        raise DetectionError(f"{path}: metrics missing quality fields: {', '.join(missing)}")
    if int(metrics.get("holdout_size", 0)) < 1:
        raise DetectionError(f"{path}: production requires a sealed holdout corpus")
    result = run_shadow(detection_id, root=root)
    if not result.passed:
        raise DetectionError(f"{detection_id}: shadow evidence did not pass: {result.detail}")
    _set_status(path, "production")
    _audit(
        root,
        {
            "event": "shadow.promote",
            "detection_id": detection_id,
            "from": meta.get("status"),
            "to": "production",
            "at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        },
    )
    return result


def rollback(detection_id: str, *, root: Path = config.ROOT) -> None:
    """Return a promoted detection to tested state."""
    path = _detection_path(detection_id, root)
    _set_status(path, "tested")
    _audit(
        root,
        {
            "event": "shadow.rollback",
            "detection_id": detection_id,
            "to": "tested",
            "at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        },
    )


def render_shadow_report(root: Path = config.ROOT) -> str:
    records: list[dict[str, object]] = []
    directory = shadow_dir(root)
    if directory.exists():
        for path in sorted(directory.glob("det-*.json")):
            records.append(json.loads(path.read_text(encoding="utf-8")))
    lines = [
        "# Shadow and Promotion Evidence",
        "",
        "Generated by `edl shadow report`. Do not edit by hand.",
        "",
        "| Detection | Fixtures | Holdout | Mutations | Status | Detail |",
        "|---|---|---|---|---|---|",
    ]
    for record in records:
        lines.append(
            f"| `{record.get('detection_id')}` | {record.get('detection_passed')} | "
            f"{record.get('holdout_passed')} | {record.get('mutations_passed')} | "
            f"{'passed' if record.get('passed') else 'failed'} | {record.get('detail')} |"
        )
    lines.append("")
    return "\n".join(lines)


def write_shadow_report(path: Path, root: Path = config.ROOT) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_shadow_report(root), encoding="utf-8")
    return path
