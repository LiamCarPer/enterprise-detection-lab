"""Bounded streaming replay with event time, watermarks, and checkpoints."""

from __future__ import annotations

import heapq
import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from .workload import WorkloadEvent


class BackpressureError(RuntimeError):
    """Raised when the bounded queue cannot accept more work."""


@dataclass(frozen=True)
class StreamingConfig:
    allowed_lateness_seconds: int = 300
    max_queue: int = 5_000
    checkpoint_path: Path | None = None
    state_ttl_seconds: int = 3_600
    max_state_groups: int = 10_000
    stop_after: int | None = None


@dataclass
class EventAccounting:
    generated: int = 0
    accepted: int = 0
    processed: int = 0
    rejected: int = 0
    duplicate: int = 0
    late: int = 0
    lost: int = 0


@dataclass(frozen=True)
class Finding:
    finding_id: str
    tenant_id: str
    entity_id: str
    scenario_id: str
    evidence_event_id: str
    event_time: datetime
    revision: int = 1


@dataclass
class StreamingResult:
    accounting: EventAccounting
    findings: list[Finding]
    watermark: datetime | None
    max_queue_depth: int
    state_groups: int
    backpressure: bool = False
    checkpoint_path: Path | None = None


@dataclass
class _State:
    seen: set[str] = field(default_factory=set)
    findings: dict[tuple[str, str, str], Finding] = field(default_factory=dict)
    watermark: datetime | None = None
    accounting: EventAccounting = field(default_factory=EventAccounting)
    pending: list[WorkloadEvent] = field(default_factory=list)


def _event_payload(event: WorkloadEvent) -> dict[str, object]:
    return {
        "event_id": event.event_id,
        "event_time": event.event_time.isoformat().replace("+00:00", "Z"),
        "arrival_time": event.arrival_time.isoformat().replace("+00:00", "Z"),
        "source": event.source,
        "event_class": event.event_class,
        "tenant_id": event.tenant_id,
        "entity_id": event.entity_id,
        "payload": event.payload,
        "label": event.label,
        "scenario_id": event.scenario_id,
    }


def _event_from_payload(data: dict[str, object]) -> WorkloadEvent:
    payload_value = data.get("payload")
    payload: dict[str, object] = {}
    if isinstance(payload_value, dict):
        payload = {str(key): value for key, value in payload_value.items()}
    return WorkloadEvent(
        event_id=str(data["event_id"]),
        event_time=datetime.fromisoformat(str(data["event_time"]).replace("Z", "+00:00")),
        arrival_time=datetime.fromisoformat(str(data["arrival_time"]).replace("Z", "+00:00")),
        source=str(data["source"]),
        event_class=str(data["event_class"]),
        tenant_id=str(data["tenant_id"]),
        entity_id=str(data["entity_id"]),
        payload=payload,
        label=(str(data["label"]) if data.get("label") else None),
        scenario_id=(str(data["scenario_id"]) if data.get("scenario_id") else None),
    )


def _load_checkpoint(path: Path) -> _State:
    if not path.is_file():
        return _State()
    data = json.loads(path.read_text(encoding="utf-8"))
    findings = {
        (item["tenant_id"], item["entity_id"], item["scenario_id"]): Finding(
            finding_id=item["finding_id"],
            tenant_id=item["tenant_id"],
            entity_id=item["entity_id"],
            scenario_id=item["scenario_id"],
            evidence_event_id=item["evidence_event_id"],
            event_time=datetime.fromisoformat(item["event_time"].replace("Z", "+00:00")),
            revision=int(item.get("revision", 1)),
        )
        for item in data.get("findings", [])
    }
    return _State(
        seen=set(data.get("seen", [])),
        findings=findings,
        watermark=(
            datetime.fromisoformat(data["watermark"].replace("Z", "+00:00"))
            if data.get("watermark")
            else None
        ),
        accounting=EventAccounting(**data.get("accounting", {})),
        pending=[_event_from_payload(item) for item in data.get("pending", [])],
    )


def _save_checkpoint(path: Path, state: _State) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "seen": sorted(state.seen),
        "watermark": (
            state.watermark.isoformat().replace("+00:00", "Z") if state.watermark else None
        ),
        "accounting": state.accounting.__dict__,
        "pending": [_event_payload(item) for item in state.pending],
        "findings": [
            {
                "finding_id": item.finding_id,
                "tenant_id": item.tenant_id,
                "entity_id": item.entity_id,
                "scenario_id": item.scenario_id,
                "evidence_event_id": item.evidence_event_id,
                "event_time": item.event_time.isoformat().replace("+00:00", "Z"),
                "revision": item.revision,
            }
            for item in state.findings.values()
        ],
    }
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def _valid(event: WorkloadEvent) -> bool:
    return bool(event.event_id and event.source and event.event_class and event.tenant_id)


def run_stream(
    events: Iterable[WorkloadEvent],
    *,
    config: StreamingConfig = StreamingConfig(),
) -> StreamingResult:
    """Process events with bounded buffering and idempotent finding revisions."""
    state = _load_checkpoint(config.checkpoint_path) if config.checkpoint_path else _State()
    queue: list[tuple[datetime, int, WorkloadEvent]] = []
    sequence = 0
    max_depth = 0
    for pending in state.pending:
        heapq.heappush(queue, (pending.event_time, sequence, pending))
        sequence += 1
    state.pending = []
    backpressure = False
    processed_now = 0

    def emit(event: WorkloadEvent) -> None:
        if event.scenario_id is None:
            return
        key = (event.tenant_id, event.entity_id, event.scenario_id)
        existing = state.findings.get(key)
        if existing is None:
            state.findings[key] = Finding(
                finding_id=f"{event.tenant_id}:{event.entity_id}:{event.scenario_id}",
                tenant_id=event.tenant_id,
                entity_id=event.entity_id,
                scenario_id=event.scenario_id,
                evidence_event_id=event.event_id,
                event_time=event.event_time,
            )
        elif existing.evidence_event_id != event.event_id:
            state.findings[key] = Finding(
                finding_id=existing.finding_id,
                tenant_id=existing.tenant_id,
                entity_id=existing.entity_id,
                scenario_id=existing.scenario_id,
                evidence_event_id=event.event_id,
                event_time=event.event_time,
                revision=existing.revision + 1,
            )

    for event in events:
        state.accounting.generated += 1
        if config.stop_after is not None and processed_now >= config.stop_after:
            break
        if not _valid(event):
            state.accounting.rejected += 1
            continue
        if event.event_id in state.seen:
            state.accounting.duplicate += 1
            continue
        state.accounting.accepted += 1
        state.seen.add(event.event_id)
        if state.watermark and event.event_time < state.watermark - timedelta(
            seconds=config.allowed_lateness_seconds
        ):
            state.accounting.late += 1
            continue
        heapq.heappush(queue, (event.event_time, sequence, event))
        sequence += 1
        max_depth = max(max_depth, len(queue))
        if len(queue) > config.max_queue:
            backpressure = True
            state.pending = [item[2] for item in queue]
            break
        if state.watermark is None or event.event_time > state.watermark:
            state.watermark = event.event_time
        watermark = state.watermark - timedelta(seconds=config.allowed_lateness_seconds)
        while queue and queue[0][0] <= watermark:
            _, _, ready = heapq.heappop(queue)
            emit(ready)
            state.accounting.processed += 1
            processed_now += 1
        if len(state.findings) > config.max_state_groups:
            raise BackpressureError("Bounded correlation state exceeded")
    if not backpressure:
        while queue:
            _, _, ready = heapq.heappop(queue)
            emit(ready)
            state.accounting.processed += 1
            processed_now += 1
    if backpressure:
        state.pending = [item[2] for item in queue]
    else:
        state.pending = []
    if config.checkpoint_path:
        _save_checkpoint(config.checkpoint_path, state)
    return StreamingResult(
        accounting=state.accounting,
        findings=sorted(state.findings.values(), key=lambda item: item.finding_id),
        watermark=state.watermark,
        max_queue_depth=max_depth,
        state_groups=len(state.findings),
        backpressure=backpressure,
        checkpoint_path=config.checkpoint_path,
    )
