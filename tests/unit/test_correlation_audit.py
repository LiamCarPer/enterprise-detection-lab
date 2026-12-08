from __future__ import annotations

from datetime import UTC, datetime

from edl.correlation import audit_correlations, correlation_summary, render_correlation_report
from edl.detection import (
    CanonicalEvent,
    CorrelationSpec,
    CorrelationStep,
    DetectionCase,
    _correlation_hit,
)


def _case(case_id: str, source: str, document: dict) -> DetectionCase:
    event = CanonicalEvent(
        source=source,
        event_class="audit",
        event_time=datetime(2026, 1, 1, tzinfo=UTC),
        ingest_time=datetime(2026, 1, 1, tzinfo=UTC),
        document=document,
        dedup_id=case_id,
    )
    return DetectionCase(case_id=case_id, kind="positive", source=source, event=event, scenario="s")


def test_correlation_audit_covers_all_correlated_detections() -> None:
    records = audit_correlations()
    assert len(records) == 26
    assert all(record.tenant_field == "tenant_id" for record in records)
    summary = correlation_summary()
    assert summary["correlated_detections"] == 26
    assert summary["weak"] + summary["moderate"] + summary["strong"] == 26
    report = render_correlation_report(records)
    assert "Correlation Semantics Audit" in report
    assert "tenant-scoped" in report


def test_correlation_rejects_cross_tenant_and_missing_keys() -> None:
    spec = CorrelationSpec(
        window_seconds=60,
        group_by=("user",),
        steps=(
            CorrelationStep(source="entra-signin", event_class="audit"),
            CorrelationStep(source="entra-audit", event_class="audit"),
        ),
    )
    cases = (
        _case("a", "entra-signin", {"tenant_id": "tenant-a", "user": "u"}),
        _case("b", "entra-audit", {"tenant_id": "tenant-b", "user": "u"}),
    )
    assert _correlation_hit(cases, spec) is False
    same = (
        _case("a", "entra-signin", {"tenant_id": "tenant-a", "user": "u"}),
        _case("b", "entra-audit", {"tenant_id": "tenant-a", "user": "u"}),
    )
    assert _correlation_hit(same, spec) is True
    missing = (
        _case("a", "entra-signin", {"tenant_id": "tenant-a"}),
        _case("b", "entra-audit", {"tenant_id": "tenant-a", "user": "u"}),
    )
    assert _correlation_hit(missing, spec) is False
