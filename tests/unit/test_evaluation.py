from __future__ import annotations

import pytest

from edl.errors import DetectionError
from edl.evaluation import (
    ConfusionMatrix,
    confidence_intervals,
    corpus_digest,
    interval_payload,
    prevalence_projection,
    wilson_interval,
)


def test_confusion_matrix_metrics_and_undefined_denominators() -> None:
    matrix = ConfusionMatrix(9, 1, 89, 1)
    assert matrix.actual_positive == 10
    assert matrix.actual_negative == 90
    assert matrix.predicted_positive == 10
    assert matrix.sample_size == 100
    assert matrix.precision == 0.9
    assert matrix.recall == 0.9
    assert matrix.false_positive_rate == pytest.approx(1 / 90)
    empty = ConfusionMatrix(0, 0, 0, 0)
    assert empty.precision is None
    assert empty.recall is None
    assert empty.false_positive_rate is None
    with pytest.raises(DetectionError):
        ConfusionMatrix(-1, 0, 0, 0)
    with pytest.raises(DetectionError):
        ConfusionMatrix(True, 0, 0, 0)  # type: ignore[arg-type]


def test_wilson_intervals_use_their_own_denominators() -> None:
    matrix = ConfusionMatrix(9, 1, 89, 1)
    intervals = confidence_intervals(matrix)
    assert intervals["precision"]["lower"] == pytest.approx(0.595843, abs=1e-5)
    assert intervals["recall"]["lower"] == pytest.approx(0.595843, abs=1e-5)
    assert intervals["false_positive_rate"]["upper"] == pytest.approx(0.060285, abs=1e-5)
    assert interval_payload(1, 0) is None
    assert wilson_interval(1, 0) is None
    with pytest.raises(DetectionError):
        wilson_interval(2, 1)


def test_prevalence_projection_includes_false_positives() -> None:
    matrix = ConfusionMatrix(5, 5, 45, 5)
    projection = prevalence_projection(
        matrix, prevalence=0.001, unit="event", daily_units=1_000_000
    )
    assert projection["alerts_per_10k_units"] == pytest.approx(1004.0, abs=0.01)
    assert projection["prevalence_adjusted_precision"] == pytest.approx(0.004980, abs=1e-6)
    assert projection["estimated_alerts_per_day"] == pytest.approx(100_400.0, abs=1.0)
    scenario = prevalence_projection(
        matrix, prevalence=0.001, unit="scenario", daily_units=1_000_000
    )
    assert scenario["estimated_alerts_per_day"] is None
    assert scenario["projection_unit"] == "scenario"
    undefined = prevalence_projection(
        ConfusionMatrix(0, 0, 0, 0), prevalence=0.1, unit="event", daily_units=1
    )
    assert undefined["alerts_per_10k_units"] is None


def test_corpus_digest_is_deterministic_and_content_bound(tmp_path) -> None:
    package = tmp_path / "package"
    (package / "fixtures").mkdir(parents=True)
    (package / "queries").mkdir()
    for kind in ("positive", "negative", "benign"):
        (package / "fixtures" / f"{kind}.json").write_text("[{}]", encoding="utf-8")
    (package / "queries" / "opensearch.json").write_text("{}", encoding="utf-8")
    first = corpus_digest(package)
    assert first == corpus_digest(package)
    (package / "fixtures" / "positive.json").write_text('[{"changed": true}]', encoding="utf-8")
    assert corpus_digest(package) != first
    with pytest.raises(DetectionError):
        corpus_digest(tmp_path / "missing")
