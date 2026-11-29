from __future__ import annotations

import pytest

from edl import config
from edl.drift import evaluate_drift
from edl.holdout import run_holdout
from edl.mutations import run_mutations
from edl.replay import generate_replay, run_backtest

pytestmark = pytest.mark.lab

PRODUCTION = (
    "DET-IDN-001",
    "DET-IDN-004",
    "DET-END-005",
    "DET-END-006",
    "DET-AGT-001",
    "DET-AGT-006",
)


@pytest.mark.parametrize("detection_id", PRODUCTION)
def test_holdout_and_mutations_for_production_candidates(detection_id: str) -> None:
    holdout = run_holdout(detection_id, root=config.ROOT)
    assert holdout.passed
    mutations = run_mutations(detection_id, root=config.ROOT)
    assert all(result.passed or not result.applicable for result in mutations)


def test_drift_classes_are_detected() -> None:
    results = evaluate_drift(config.ROOT)
    assert len(results) == 5
    assert all(result.detected for result in results)


def test_replay_and_backtest_execute() -> None:
    events = generate_replay(config.ROOT, days=30)
    assert len(events) > 100
    rows = run_backtest(config.ROOT)
    assert len(rows) >= 55
    assert sum(row.hits for row in rows) > 0
