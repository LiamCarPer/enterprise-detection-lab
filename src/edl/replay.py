"""Deterministic 30-day replay and backtest."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

from . import config
from .artifacts import discover_artifacts
from .detection import build_search_body, extract_hit_ids, load_detection_package
from .errors import DetectionError
from .ingest import OpenSearchClient, format_timestamp, normalize_event
from .loader import load_json, load_mapping
from .telemetry import TelemetrySource, load_sources


@dataclass(frozen=True)
class ReplayEvent:
    source: str
    event: dict[str, Any]
    timestamp: str
    injected: bool = False


@dataclass(frozen=True)
class BacktestRow:
    detection_id: str
    domain: str
    hits: int
    alerts_per_day: float
    p50_ms: float
    p95_ms: float
    injected_hits: int


def _time_field(source: TelemetrySource) -> str:
    return str(source.data.get("event_time_field", "timestamp"))


def _shift_event_time(
    source: TelemetrySource, event: dict[str, Any], target: datetime
) -> dict[str, Any]:
    item = dict(event)
    field = _time_field(source)
    original = event.get(field)
    if isinstance(original, (int, float)) and not isinstance(original, bool):
        item[field] = target.timestamp()
    else:
        item[field] = format_timestamp(target)
    return item


def generate_replay(root: Path = config.ROOT, *, days: int = 30) -> list[ReplayEvent]:
    """Build a deterministic 30-day event stream from source samples."""
    sources = load_sources(root)
    samples: list[tuple[TelemetrySource, list[dict[str, Any]]]] = []
    for source in sources:
        sample = source.data.get("sample_data")
        if not isinstance(sample, dict):
            continue
        path = root / str(sample.get("path", ""))
        if not path.is_file():
            continue
        data = load_json(path)
        if isinstance(data, list) and data:
            samples.append((source, data))
    if not samples:
        raise DetectionError("No source samples available for replay")

    start = datetime(2026, 11, 1, tzinfo=UTC)
    events: list[ReplayEvent] = []
    for day in range(days):
        for hour in range(24):
            source, data = samples[(day * 24 + hour) % len(samples)]
            event = data[(day + hour) % len(data)]
            stamp = start + timedelta(days=day, hours=hour)
            shifted = _shift_event_time(source, event, stamp)
            if (day + hour) % 19 == 0:
                shifted = dict(shifted)
                shifted["_replay_duplicate"] = True
            if (day + hour) % 41 == 0:
                shifted = _shift_event_time(source, shifted, stamp - timedelta(days=1))
                shifted["_replay_late"] = True
            events.append(ReplayEvent(source.id, shifted, format_timestamp(stamp)))

    # Inject flagship positive fixtures at deterministic points.
    injected_sources = {
        "DET-IDN-004": ("entra-signin", "entra-audit"),
        "DET-END-006": ("macos-endpoint",),
        "DET-AGT-001": ("ai-agent-runtime",),
    }
    by_source = {source.id: source for source in sources}
    for offset, (detection_id, source_ids) in enumerate(injected_sources.items()):
        package = _package_for(detection_id, root)
        fixtures = load_json(package / "fixtures" / "positive.json")
        if not isinstance(fixtures, list):
            continue
        for index, fixture in enumerate(fixtures):
            source_id = str(fixture.get("source"))
            if source_id not in source_ids:
                continue
            injected_source = by_source.get(source_id)
            if injected_source is None:
                continue
            when = start + timedelta(days=(offset * 7 + index) % days, hours=10 + index)
            shifted = _shift_event_time(injected_source, fixture["event"], when)
            events.append(ReplayEvent(source_id, shifted, format_timestamp(when), injected=True))
    return events


def _package_for(detection_id: str, root: Path) -> Path:
    for ref in discover_artifacts(root):
        if ref.kind != "detection":
            continue
        meta = load_mapping(ref.meta_path)
        if meta.get("id") == detection_id:
            return ref.path
    raise DetectionError(f"Detection not found: {detection_id}")


def _percentile(values: list[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    position = round((len(ordered) - 1) * fraction)
    return ordered[max(0, min(position, len(ordered) - 1))]


def run_backtest(
    root: Path = config.ROOT,
    *,
    client: OpenSearchClient | None = None,
) -> list[BacktestRow]:
    """Replay the synthetic stream and execute every detection query against it."""
    events = generate_replay(root)
    sources = {source.id: source for source in load_sources(root)}
    normalized = []
    injected_ids: set[str] = set()
    for event in events:
        source = sources[event.source]
        canonical = normalize_event(source, event.event, ingest_time=datetime.now(UTC))
        normalized.append(canonical)
        if event.injected:
            injected_ids.add(canonical.dedup_id)

    active = client or OpenSearchClient()
    index = f"edl-events-replay-{uuid4().hex[:8]}"
    rows: list[BacktestRow] = []
    try:
        active.bulk(index, [(event.dedup_id, event.document) for event in normalized], refresh=True)
        for ref in discover_artifacts(root):
            if ref.kind != "detection":
                continue
            meta = load_mapping(ref.meta_path)
            if "_template" in ref.path.parts:
                continue
            package = load_detection_package(ref.path, sources, ingest_time=datetime.now(UTC))
            body = build_search_body(package.query, 10000)
            latencies: list[float] = []
            matched: set[str] = set()
            for _ in range(3):
                started = time.perf_counter()
                response = active.search(index, body)
                latencies.append((time.perf_counter() - started) * 1000)
                matched = extract_hit_ids(response)
            rows.append(
                BacktestRow(
                    detection_id=package.detection_id,
                    domain=str(meta.get("domain", "")),
                    hits=len(matched),
                    alerts_per_day=round(len(matched) / 30, 3),
                    p50_ms=_percentile(latencies, 0.50),
                    p95_ms=_percentile(latencies, 0.95),
                    injected_hits=len(matched & injected_ids),
                )
            )
    finally:
        active.delete_matching(index)
        if client is None:
            active.close()
    return sorted(rows, key=lambda row: (-row.hits, row.detection_id))


def render_backtest(rows: list[BacktestRow], replay_events: int) -> str:
    total_hits = sum(row.hits for row in rows)
    noisy = sorted(rows, key=lambda row: (-row.hits, row.detection_id))[:10]
    injected = sum(row.injected_hits for row in rows)
    lines = [
        "# Replay Backtest",
        "",
        "Generated by `edl backtest run`. Do not edit by hand.",
        "",
        "## Replay shape",
        "",
        f"- Events generated: {replay_events}",
        "- Days: 30",
        f"- Total query hits: {total_hits}",
        f"- Injected campaign fixtures matched: {injected}",
        "",
        "## Alert volume",
        "",
        "| Detection | Domain | Hits | Alerts per day | Injected hits | p50 ms | p95 ms |",
        "|---|---|---:|---:|---:|---:|---:|",
    ]
    for row in noisy:
        lines.append(
            f"| `{row.detection_id}` | {row.domain} | {row.hits} | {row.alerts_per_day} | "
            f"{row.injected_hits} | {row.p50_ms:.1f} | {row.p95_ms:.1f} |"
        )
    lines.extend(
        [
            "",
            "## Top noisy rules",
            "",
        ]
    )
    for row in noisy:
        lines.append(f"- `{row.detection_id}`: {row.hits} hits, {row.alerts_per_day} alerts/day")
    lines.extend(
        [
            "",
            "## Method",
            "",
            "The replay is deterministic. It cycles source samples across 30 days, adds",
            "duplicate and late markers, and injects flagship positive fixtures. Every",
            "detection query is executed against the replay index. The hit count is not a",
            "production alert count; it measures query behavior on a small synthetic stream.",
            "",
        ]
    )
    return "\n".join(lines)


def write_backtest(path: Path, rows: list[BacktestRow], replay_events: int) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_backtest(rows, replay_events), encoding="utf-8")
    return path


def write_replay_manifest(path: Path, events: list[ReplayEvent]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "events": len(events),
        "days": 30,
        "injected": sum(event.injected for event in events),
        "duplicates": sum(bool(event.event.get("_replay_duplicate")) for event in events),
        "late": sum(bool(event.event.get("_replay_late")) for event in events),
        "sources": sorted({event.source for event in events}),
    }
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path
