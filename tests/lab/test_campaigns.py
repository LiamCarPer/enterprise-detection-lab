from __future__ import annotations

import pytest

from edl import config
from edl.campaigns import evaluate_campaigns, load_campaigns
from edl.detection import run_detections
from edl.ingest import OpenSearchClient

pytestmark = pytest.mark.lab


def test_campaigns_meet_strict_coverage_target() -> None:
    client = OpenSearchClient()
    try:
        results = run_detections(config.ROOT, client=client, latency_runs=1)
        outcomes = {result.detection_id: result.passed for result in results}
        campaigns = load_campaigns(config.ROOT)
        coverage = evaluate_campaigns(campaigns, outcomes)
        assert len(campaigns) == 10
        steps = sum(len(item.steps) for item in coverage)
        strict = sum(item.strict_detected for item in coverage)
        assert steps >= 40
        assert strict / steps >= 0.8
        gaps = [step for item in coverage for step in item.steps if not step.expected_detections]
        assert gaps
        assert all(step.gap_reason for step in gaps)
    finally:
        client.close()
