from __future__ import annotations

from edl.economics import (
    ResourceMeasurement,
    ResourceReport,
    measure_stream,
    render_resource_report,
)


def _measurement(**overrides: object) -> ResourceMeasurement:
    values: dict[str, object] = {
        "profile": "smoke",
        "repetition": 1,
        "events": 10_000,
        "processed": 9_900,
        "findings": 282,
        "wall_seconds": 0.5,
        "cpu_seconds": 0.4,
        "peak_memory_bytes": 2_400_000,
        "checkpoint_bytes": 458_000,
        "findings_correct": True,
        "strategy": "checkpointed",
        "state_groups": 282,
        "max_queue_depth": 12,
        "bytes_scanned": 1_000_000,
        "query_count": 0,
        "batch_latency_ms": 500.0,
    }
    values.update(overrides)
    return ResourceMeasurement(**values)  # type: ignore[arg-type]


def test_resource_report_separates_measurements_and_monetary_model() -> None:
    report = ResourceReport(
        measurements=(_measurement(),),
        hardware={"platform": "Linux", "python": "3.12"},
        workloads={
            "smoke": {
                "target_events": 10_000,
                "generated_events": 10_000,
                "seed": 20261201,
                "input_payload_bytes": 1_000_000,
                "security_rate": 0.03,
                "duplicate_rate": 0.01,
                "invalid_rate": 0.005,
                "late_rate": 0.01,
                "allowed_lateness_seconds": 300,
            }
        },
        methodology={"repetitions_per_strategy": "1", "cache_conditions": "warm imports"},
    )
    text = render_resource_report(report)
    assert "Monetary cost figures" in text
    assert "Correctness prerequisite" in text
    assert "Methodology" in text
    assert "Workload configuration" in text
    assert "smoke" in text
    assert "0.500" in text
    assert "Strategy comparison" in text
    assert "Overall measurement variance" in text


def test_strategy_comparison_is_suppressed_when_correctness_fails() -> None:
    report = ResourceReport(
        measurements=(
            _measurement(),
            _measurement(strategy="no_checkpoint", findings_correct=False, wall_seconds=0.1),
        ),
        hardware={"platform": "Linux", "python": "3.12"},
    )
    text = render_resource_report(report)
    assert "correctness prerequisite failed" in text
    assert "no optimization comparison" in text
    assert "At least one run lost or changed required findings" in text


def test_measure_stream_records_actual_environment_and_workload() -> None:
    report = measure_stream("smoke", 1, strategies=("no_checkpoint",))
    assert len(report.measurements) == 1
    measurement = report.measurements[0]
    assert measurement.events == 10_000
    assert measurement.processed > 0
    assert measurement.findings > 0
    assert measurement.state_groups == measurement.findings
    assert measurement.checkpoint_bytes == 0
    assert measurement.query_count == 0
    assert measurement.bytes_scanned > 0
    assert measurement.findings_correct is True
    assert measurement.wall_seconds > 0
    assert report.hardware["edl_version"]
    assert report.hardware["os"]
    assert "execution_backend" in report.hardware
    assert report.workloads["smoke"]["generated_events"] == 10_000
    assert "cache_conditions" in report.methodology
    assert "no_checkpoint" in render_resource_report(report)
