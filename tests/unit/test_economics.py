from __future__ import annotations

from edl.economics import ResourceMeasurement, ResourceReport, render_resource_report


def test_resource_report_separates_measurements_and_monetary_model() -> None:
    report = ResourceReport(
        measurements=(
            ResourceMeasurement(
                profile="smoke",
                repetition=1,
                events=10_000,
                processed=9_900,
                findings=282,
                wall_seconds=0.5,
                cpu_seconds=0.4,
                peak_memory_bytes=2_400_000,
                checkpoint_bytes=458_000,
                findings_correct=True,
            ),
        ),
        hardware={"platform": "Linux", "python": "3.12"},
    )
    text = render_resource_report(report)
    assert "Monetary cost figures" in text
    assert "Correctness prerequisite" in text
    assert "smoke" in text
    assert "0.500" in text
