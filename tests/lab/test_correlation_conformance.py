from __future__ import annotations

import pytest

from edl.correlation_conformance import (
    render_correlation_conformance,
    run_correlation_conformance,
)

pytestmark = pytest.mark.lab


def test_correlation_conformance_matches_opensearch_and_duckdb() -> None:
    result, differential = run_correlation_conformance()
    assert result.equivalent is True
    assert result.opensearch_scenarios == result.duckdb_scenarios
    assert len(differential) >= 6
    assert all(case.equivalent for case in differential)
    report = render_correlation_conformance(result, differential)
    assert "Native Correlation Conformance" in report
    assert "Semantic differential cases" in report
