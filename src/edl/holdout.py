"""Sealed holdout evaluation for production candidates."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from . import config
from .artifacts import discover_artifacts
from .detection import (
    DetectionCase,
    _correlation_hit,
    build_search_body,
    extract_hit_ids,
    load_detection_package,
)
from .errors import DetectionError, IngestError
from .ingest import OpenSearchClient, normalize_event
from .loader import load_json, load_mapping
from .telemetry import load_sources


@dataclass(frozen=True)
class HoldoutResult:
    detection_id: str
    sample_size: int
    true_positives: int
    false_negatives: int
    false_positives: int
    true_negatives: int
    passed: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "detection_id": self.detection_id,
            "sample_size": self.sample_size,
            "true_positives": self.true_positives,
            "false_negatives": self.false_negatives,
            "false_positives": self.false_positives,
            "true_negatives": self.true_negatives,
            "passed": self.passed,
        }


def holdout_path(detection_id: str, root: Path = config.ROOT) -> Path:
    return root / "lab" / "datasets" / "synthetic" / "holdout" / f"{detection_id}.json"


def _package_path(detection_id: str, root: Path) -> Path:
    for ref in discover_artifacts(root):
        if ref.kind != "detection":
            continue
        meta = load_mapping(ref.meta_path)
        if meta.get("id") == detection_id:
            return ref.path
    raise DetectionError(f"Detection not found: {detection_id}")


def run_holdout(
    detection_id: str,
    *,
    root: Path = config.ROOT,
    client: OpenSearchClient | None = None,
    ingest_time: datetime | None = None,
) -> HoldoutResult:
    """Evaluate a detection against its sealed holdout corpus."""
    path = holdout_path(detection_id, root)
    if not path.is_file():
        raise DetectionError(f"Holdout not found: {path}")
    data = load_json(path)
    if not isinstance(data, list) or not data:
        raise DetectionError(f"{path}: holdout must be a non-empty array")

    sources = {source.id: source for source in load_sources(root)}
    package = load_detection_package(
        _package_path(detection_id, root), sources, ingest_time=ingest_time
    )
    cases: list[DetectionCase] = []
    for position, item in enumerate(data, start=1):
        if not isinstance(item, dict) or "event" not in item or "source" not in item:
            raise DetectionError(f"{path}: holdout item {position} is invalid")
        source_id = str(item["source"])
        source = sources.get(source_id)
        if source is None:
            raise DetectionError(f"{path}: unknown source {source_id}")
        try:
            normalized = normalize_event(
                source, item["event"], ingest_time=ingest_time or datetime.now(UTC)
            )
        except IngestError as exc:
            raise DetectionError(f"{path}: holdout item {position}: {exc}") from exc
        kind = str(item.get("kind", "positive"))
        if kind not in {"positive", "negative", "benign"}:
            raise DetectionError(f"{path}: holdout item {position} has invalid kind")
        cases.append(
            DetectionCase(
                case_id=f"holdout-{position:03d}",
                kind=kind,  # type: ignore[arg-type]
                source=source_id,
                event=normalized,
                scenario=str(item.get("scenario", f"holdout-{position:03d}")),
            )
        )

    active = client or OpenSearchClient()
    index = f"edl-events-holdout-{detection_id.lower()}-{uuid4().hex[:8]}"
    try:
        active.bulk(index, [(case.case_id, case.event.document) for case in cases], refresh=True)
        body = build_search_body(package.query, len(cases))
        matched = extract_hit_ids(active.search(index, body))
    finally:
        active.delete_matching(index)
        if client is None:
            active.close()

    if package.correlation is not None:
        scenarios: dict[str, list[DetectionCase]] = {}
        for case in cases:
            scenarios.setdefault(case.scenario, []).append(case)
        tp = fn = fp = tn = 0
        for scenario_cases in scenarios.values():
            kind = scenario_cases[0].kind
            matched_cases = [case for case in scenario_cases if case.case_id in matched]
            hit = _correlation_hit(matched_cases, package.correlation)
            if kind == "positive":
                tp += int(hit)
                fn += int(not hit)
            else:
                fp += int(hit)
                tn += int(not hit)
        sample_size = len(scenarios)
    else:
        tp = sum(case.kind == "positive" and case.case_id in matched for case in cases)
        fn = sum(case.kind == "positive" and case.case_id not in matched for case in cases)
        fp = sum(case.kind != "positive" and case.case_id in matched for case in cases)
        tn = sum(case.kind != "positive" and case.case_id not in matched for case in cases)
        sample_size = len(cases)

    return HoldoutResult(
        detection_id=detection_id,
        sample_size=sample_size,
        true_positives=tp,
        false_negatives=fn,
        false_positives=fp,
        true_negatives=tn,
        passed=fn == 0 and fp == 0,
    )


def render_holdout_report(results: list[HoldoutResult]) -> str:
    lines = [
        "# Holdout Results",
        "",
        "Generated by `edl quality holdout`. Do not edit by hand.",
        "",
        "| Detection | Cases | TP | FN | FP | TN | Status |",
        "|---|---:|---:|---:|---:|---:|---|",
    ]
    for result in sorted(results, key=lambda item: item.detection_id):
        lines.append(
            f"| `{result.detection_id}` | {result.sample_size} | {result.true_positives} | "
            f"{result.false_negatives} | {result.false_positives} | {result.true_negatives} | "
            f"{'passed' if result.passed else 'failed'} |"
        )
    lines.extend(
        [
            "",
            "The holdout corpus is stored separately from authoring fixtures and is not used",
            "during detection authoring. It is small and synthetic, so it measures contract",
            "stability rather than production accuracy.",
            "",
        ]
    )
    return "\n".join(lines)


def write_holdout_report(path: Path, results: list[HoldoutResult]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_holdout_report(results), encoding="utf-8")
    return path
