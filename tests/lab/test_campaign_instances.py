from __future__ import annotations

import pytest

from edl.campaign_runtime import (
    evaluate_campaign_instances,
    load_campaign_instances,
    render_campaign_execution_report,
)
from edl.ingest import OpenSearchClient

pytestmark = pytest.mark.lab


def test_campaign_instances_execute_through_the_pipeline() -> None:
    client = OpenSearchClient()
    try:
        instances = load_campaign_instances()
        results = evaluate_campaign_instances(instances, client=client)
    finally:
        client.close()
    steps = [step for result in results for step in result.steps]
    assert len(results) == 10
    assert len(steps) == 49
    validated = sum(step.actual_status == "validated" for step in steps)
    missed = sum(step.actual_status == "missed" for step in steps)
    unobservable = sum(step.actual_status == "unobservable" for step in steps)
    assert validated >= 35
    assert missed <= 10
    assert unobservable == 2
    report = render_campaign_execution_report(results)
    assert "candidate query hit" in report
