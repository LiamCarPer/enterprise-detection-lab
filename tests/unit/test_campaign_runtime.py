from __future__ import annotations

from edl.campaign_runtime import (
    InstanceExecution,
    StepExecution,
    load_campaign_instances,
    render_campaign_execution_report,
)


def test_campaign_instances_load_and_cover_all_campaigns() -> None:
    instances = load_campaign_instances()
    assert len(instances) == 10
    assert {instance.campaign_id for instance in instances} == {
        f"CMP-{index:03d}" for index in range(1, 11)
    }
    assert sum(len(instance.ground_truth) for instance in instances) == 49
    assert all(instance.events for instance in instances)


def test_campaign_execution_report_is_explicit() -> None:
    result = InstanceExecution(
        instance_id="CMP-001-I01",
        campaign_id="CMP-001",
        scenario="test",
        steps=(
            StepExecution(
                step_id="S01",
                expected_status="validated",
                actual_status="validated",
                expected_detections=("DET-IDN-001",),
                observed_detections=("DET-IDN-001",),
                detail="all expected detections fired",
            ),
            StepExecution(
                step_id="S02",
                expected_status="validated",
                actual_status="missed",
                expected_detections=("DET-IDN-002",),
                observed_detections=(),
                detail="entity attribution mismatch",
            ),
        ),
    )
    report = render_campaign_execution_report([result])
    assert "Campaign Instance Execution" in report
    assert "Validated: 1" in report
    assert "Missed: 1" in report
    assert "entity attribution mismatch" in report
