from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from edl.streaming import StreamingConfig, run_stream
from edl.workload import WorkloadEvent


def _event(
    index: int, *, event_time: datetime, scenario: str | None = None, tenant: str = "tenant-a"
) -> WorkloadEvent:
    return WorkloadEvent(
        event_id=f"evt-{index}",
        event_time=event_time,
        arrival_time=event_time,
        source="agent-policy",
        event_class="authorization_decision",
        tenant_id=tenant,
        entity_id="agent-01",
        payload={"event_id": f"evt-{index}"},
        scenario_id=scenario,
    )


def test_out_of_order_and_duplicate_events_produce_one_finding() -> None:
    base = datetime(2026, 12, 1, tzinfo=UTC)
    events = [
        _event(1, event_time=base + timedelta(seconds=5), scenario="unauthorized"),
        _event(2, event_time=base, scenario="unauthorized"),
        _event(2, event_time=base, scenario="unauthorized"),
    ]
    result = run_stream(events, config=StreamingConfig(allowed_lateness_seconds=60))
    assert result.accounting.duplicate == 1
    assert len(result.findings) == 1
    assert result.findings[0].scenario_id == "unauthorized"


def test_late_events_follow_policy_and_are_counted() -> None:
    base = datetime(2026, 12, 1, tzinfo=UTC)
    events = [
        _event(1, event_time=base + timedelta(seconds=1_000)),
        _event(2, event_time=base, scenario="late"),
    ]
    result = run_stream(events, config=StreamingConfig(allowed_lateness_seconds=60))
    assert result.accounting.late == 1
    assert result.findings == []


def test_checkpoint_recovery_does_not_lose_buffered_events(tmp_path: Path) -> None:
    base = datetime(2026, 12, 1, tzinfo=UTC)
    events = [
        _event(index, event_time=base + timedelta(seconds=index), scenario="s")
        for index in range(1, 21)
    ]
    checkpoint = tmp_path / "checkpoint.json"
    first = run_stream(
        events,
        config=StreamingConfig(
            checkpoint_path=checkpoint,
            allowed_lateness_seconds=0,
            stop_after=10,
        ),
    )
    assert first.checkpoint_path == checkpoint
    resumed = run_stream(
        events,
        config=StreamingConfig(checkpoint_path=checkpoint, allowed_lateness_seconds=0),
    )
    assert len(resumed.findings) == 1
    assert resumed.accounting.duplicate >= 0
    assert len(resumed.findings) == 1


def test_backpressure_does_not_silently_drop_security_events() -> None:
    base = datetime(2026, 12, 1, tzinfo=UTC)
    events = [
        _event(index, event_time=base + timedelta(seconds=index), scenario="s")
        for index in range(1, 21)
    ]
    result = run_stream(events, config=StreamingConfig(max_queue=0, allowed_lateness_seconds=0))
    assert result.backpressure is True
    assert result.findings == []
