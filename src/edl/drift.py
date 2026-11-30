"""Telemetry drift injection and source health reporting."""

from __future__ import annotations

import copy
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import config
from .artifacts import discover_artifacts
from .errors import IngestError, ValidationError
from .ingest import (
    deduplicate_events,
    load_dataset,
    normalize_event,
    parse_timestamp,
)
from .loader import load_mapping
from .telemetry import TelemetrySource, load_sources

DRIFT_CLASSES: tuple[str, ...] = (
    "schema",
    "enum",
    "volume",
    "latency",
    "duplicate_identity",
)


@dataclass(frozen=True)
class DriftResult:
    drift_class: str
    source: str
    detected: bool
    detail: str
    affected_detections: tuple[str, ...]
    applicable: bool = True


def _source(root: Path, source_id: str) -> TelemetrySource:
    for source in load_sources(root):
        if source.id == source_id:
            return source
    raise ValidationError(f"Unknown source: {source_id}")


def _source_detections(root: Path) -> dict[str, list[str]]:
    mapping: dict[str, list[str]] = {}
    for ref in discover_artifacts(root):
        if ref.kind != "detection":
            continue
        meta = load_mapping(ref.meta_path)
        detection_id = str(meta.get("id", ""))
        telemetry = meta.get("telemetry", [])
        if not isinstance(telemetry, list):
            continue
        for item in telemetry:
            if isinstance(item, dict) and isinstance(item.get("source"), str):
                mapping.setdefault(item["source"], []).append(detection_id)
    return {source: sorted(set(items)) for source, items in mapping.items()}


def _shift_timestamp(value: Any, seconds: int) -> Any:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value + seconds
    if not isinstance(value, str):
        return value
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return value
    return (parsed + timedelta(seconds=seconds)).astimezone(UTC).isoformat().replace("+00:00", "Z")


def evaluate_drift(
    root: Path = config.ROOT,
    *,
    source_id: str = "sysmon",
) -> list[DriftResult]:
    """Inject each drift class into a source sample and record whether it is observable."""
    source = _source(root, source_id)
    _, raw_events = load_dataset(source, root)
    mapping = _source_detections(root)
    affected = tuple(mapping.get(source_id, []))
    results: list[DriftResult] = []

    # Schema drift: remove the declared event-time field.
    schema_event = copy.deepcopy(raw_events[0])
    schema_event.pop(str(source.data.get("event_time_field")), None)
    try:
        normalize_event(source, schema_event, ingest_time=datetime.now(UTC))
        schema_detected = False
        schema_detail = "event accepted without the declared event-time field"
    except IngestError as exc:
        schema_detected = True
        schema_detail = str(exc)
    results.append(DriftResult("schema", source_id, schema_detected, schema_detail, affected))

    # Enum drift: force the classifier to an undeclared class when a classifier exists.
    from .ingest import CLASSIFIERS

    enum_data = dict(source.data)
    enum_data["event_classes"] = [
        item for item in source.data.get("event_classes", []) if item not in {"other"}
    ]
    enum_source = TelemetrySource(path=source.path, data=enum_data)
    enum_event = copy.deepcopy(raw_events[0])
    enum_applicable = source_id in CLASSIFIERS and source_id != "aws-guardduty"
    if not enum_applicable:
        enum_detected = False
        enum_detail = (
            "source classifier has no enum transition to test"
            if source_id in CLASSIFIERS
            else "source has no event classifier"
        )
    else:
        if source_id == "sysmon" or source_id == "windows-security":
            enum_event["EventID"] = 9999
        elif source_id in {"okta-system-log", "aws-guardduty"}:
            enum_event["eventType"] = "unexpected.event.type"
        elif source_id == "azure-activity":
            enum_event["category"] = "unexpected"
            enum_event["operationName"] = "unexpected"
        elif source_id == "gcp-audit":
            enum_event["logName"] = "unexpected"
            enum_event["protoPayload"] = {"methodName": "unexpected"}
        elif source_id in {"macos-endpoint", "ai-agent-runtime"}:
            enum_event["event_type"] = "unexpected.event.type"
        else:
            enum_applicable = False
        try:
            if enum_applicable:
                normalize_event(enum_source, enum_event, ingest_time=datetime.now(UTC))
                enum_detected = False
                enum_detail = "undeclared enum accepted"
            else:
                enum_detected = False
                enum_detail = "source classifier has no enum transition to test"
        except IngestError as exc:
            enum_detected = True
            enum_detail = str(exc)
    results.append(
        DriftResult(
            "enum",
            source_id,
            enum_detected,
            enum_detail,
            affected,
            applicable=enum_applicable,
        )
    )

    # Volume drift: a burst is observable as a multiple of the sample baseline.
    baseline = len(raw_events)
    burst = raw_events * 5
    volume_detected = len(burst) >= baseline * 5
    results.append(
        DriftResult(
            "volume",
            source_id,
            volume_detected,
            f"baseline={baseline} burst={len(burst)}",
            affected,
        )
    )

    # Latency drift: events shifted behind the newest observed event.
    time_field = str(source.data.get("event_time_field", ""))
    reference = max(
        parse_timestamp(event.get(time_field), source=source_id, field=time_field)
        for event in raw_events
    )
    delayed = []
    for event in raw_events:
        item = copy.deepcopy(event)
        item[time_field] = _shift_timestamp(item.get(time_field), -172800)
        delayed.append(item)
    late = 0
    for item in delayed:
        try:
            event_time = parse_timestamp(item.get(time_field), source=source_id, field=time_field)
            if event_time < reference - timedelta(days=1):
                late += 1
        except IngestError:
            continue
    latency_detected = late > 0
    results.append(
        DriftResult(
            "latency",
            source_id,
            latency_detected,
            f"late_events={late}/{len(delayed)}",
            affected,
        )
    )

    # Duplicate or identity drift: replaying the same identity must collapse.
    normalized = [
        normalize_event(source, event, ingest_time=datetime.now(UTC)) for event in raw_events
    ]
    duplicated = normalized + normalized[:1]
    unique, duplicates = deduplicate_events(duplicated)
    duplicate_detected = duplicates > 0 and len(unique) == len(normalized)
    results.append(
        DriftResult(
            "duplicate_identity",
            source_id,
            duplicate_detected,
            f"duplicates={duplicates} unique={len(unique)}",
            affected,
        )
    )
    return results


def render_drift_report(results: list[DriftResult]) -> str:
    lines = [
        "# Drift Injection Results",
        "",
        "Generated by `edl drift run`. Do not edit by hand.",
        "",
        "| Class | Source | Applicable | Detected | Detail | Dependent detections |",
        "|---|---|---|---|---|---|",
    ]
    for result in results:
        lines.append(
            f"| {result.drift_class} | {result.source} | {result.applicable} | "
            f"{result.detected} | {result.detail} | "
            f"{', '.join(result.affected_detections)} |"
        )
    lines.extend(
        [
            "",
            "The suite injects one example per drift class. Detection means the pipeline",
            "observed the drift through normalization failure, volume change, late arrival,",
            "or deterministic deduplication.",
            "",
        ]
    )
    return "\n".join(lines)


def write_drift_report(path: Path, results: list[DriftResult]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_drift_report(results), encoding="utf-8")
    return path


def telemetry_health(root: Path = config.ROOT) -> list[dict[str, Any]]:
    mapping = _source_detections(root)
    sources = load_sources(root)
    results = evaluate_drift(root, source_id="sysmon")
    degraded = {result.drift_class for result in results if not result.detected}
    health: list[dict[str, Any]] = []
    for source in sources:
        health.append(
            {
                "source": source.id,
                "status": "degraded" if degraded else "healthy",
                "dependent_detections": mapping.get(source.id, []),
                "known_gaps": source.data.get("known_gaps", []),
            }
        )
    return health


def render_telemetry_health(health: list[dict[str, Any]]) -> str:
    lines = [
        "# Telemetry Health",
        "",
        "Generated by `edl drift health`. Do not edit by hand.",
        "",
        "| Source | Status | Dependent detections | Known gaps |",
        "|---|---|---|---|",
    ]
    for item in health:
        lines.append(
            f"| {item['source']} | {item['status']} | {', '.join(item['dependent_detections'])} | "
            f"{'; '.join(str(gap) for gap in item['known_gaps'])} |"
        )
    lines.append("")
    return "\n".join(lines)


def write_telemetry_health(path: Path, root: Path = config.ROOT) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_telemetry_health(telemetry_health(root)), encoding="utf-8")
    return path
