from __future__ import annotations

import pytest

from edl.counterfactual import render_counterfactual_report, run_counterfactuals
from edl.ingest import OpenSearchClient

pytestmark = pytest.mark.lab


def test_semantic_counterfactual_suites_pass() -> None:
    client = OpenSearchClient()
    try:
        results = run_counterfactuals(client=client)
    finally:
        client.close()
    assert len(results) == 6
    assert all(result.passed for result in results)
    report = render_counterfactual_report(results)
    assert "Semantic Counterfactual Results" in report
    assert "Passed: 6" in report
    assert "does_not_fire" in report
