from __future__ import annotations

import json
from pathlib import Path

import pytest

from edl.errors import DetectionError
from edl.inventory import load_inventory
from edl.metrics import (
    load_detection_metrics,
    metrics_report_is_current,
    render_metrics_report,
    write_metrics_report,
)


def _package(tmp_path: Path, **overrides: object) -> Path:
    path = tmp_path / "detections" / "identity" / "test"
    path.mkdir(parents=True)
    meta = {
        "id": "DET-IDN-001",
        "title": "Test Detection",
        "domain": "identity",
        "status": "tested",
        "owner": "detection-engineering",
        "version": "1.0.0",
    }
    metrics: dict[str, object] = {
        "detection_id": "DET-IDN-001",
        "measured_at": "2026-11-30T00:00:00Z",
        "sample_size": 4,
        "evaluation_unit": "event",
        "precision": 1.0,
        "recall": 1.0,
        "false_positive_rate": 0.0,
        "latency_ms_p50": 1.0,
        "latency_ms_p95": 2.0,
        "method": "Test evaluation.",
        "limitations": ["Synthetic fixtures only."],
        "evaluation": {
            "schema_version": "2",
            "unit": "event",
            "corpus": {"id": "test-v1", "sha256": "a" * 64},
            "detector": {"id": "DET-IDN-001", "version": "1.0.0"},
            "evaluator": {"version": "1.1.0"},
            "sufficient_statistics": {
                "true_positives": 1,
                "false_positives": 0,
                "true_negatives": 3,
                "false_negatives": 0,
            },
            "populations": {
                "actual_positive": 1,
                "actual_negative": 3,
                "predicted_positive": 1,
            },
            "candidate_query_hits": 1,
            "completed_findings": 1,
        },
    }
    for key, value in overrides.items():
        if key.startswith("meta_"):
            meta[key.removeprefix("meta_")] = value
        else:
            metrics[key] = value
    meta_text = "\n".join(f"{key}: {value}" for key, value in meta.items()) + "\n"
    (path / "meta.yaml").write_text(meta_text, encoding="utf-8")
    (path / "metrics.json").write_text(json.dumps(metrics), encoding="utf-8")
    return path


def test_load_detection_metrics_from_repository() -> None:
    metrics = load_detection_metrics()
    inventory = load_inventory()
    assert {item.detection_id for item in metrics} == inventory.active_ids
    assert len(metrics) == 55
    assert all(item.true_positives >= 0 for item in metrics)
    assert all(item.path.is_relative_to("detections") for item in metrics)


def test_render_and_check_metrics_report(tmp_path: Path) -> None:
    metrics = load_detection_metrics()
    report = render_metrics_report(metrics)
    assert "Active detections: 55" in report
    assert "Confusion matrix" in report
    assert "DET-IDN-001" in report
    assert "Author-visible synthetic fixture replay" in report
    assert "not" in report and "production measurements" in report

    path = tmp_path / "detection-metrics.md"
    assert not metrics_report_is_current(path, metrics)
    write_metrics_report(path, metrics)
    assert metrics_report_is_current(path, metrics)
    path.write_text("stale", encoding="utf-8")
    assert not metrics_report_is_current(path, metrics)


def test_load_detection_metrics_requires_metrics(tmp_path: Path) -> None:
    path = tmp_path / "detections" / "identity" / "test"
    path.mkdir(parents=True)
    (path / "meta.yaml").write_text(
        "id: DET-IDN-001\ntitle: Test Detection\ndomain: identity\nstatus: tested\n",
        encoding="utf-8",
    )
    with pytest.raises(DetectionError):
        load_detection_metrics(tmp_path)


def test_load_detection_metrics_rejects_missing_evaluation(tmp_path: Path) -> None:
    _package(tmp_path, evaluation=None)
    with pytest.raises(DetectionError, match="evaluation"):
        load_detection_metrics(tmp_path)


def test_load_detection_metrics_rejects_mismatched_counts(tmp_path: Path) -> None:
    _package(
        tmp_path,
        sample_size=10,
    )
    with pytest.raises(DetectionError, match="sample_size"):
        load_detection_metrics(tmp_path)


def test_load_detection_metrics_rejects_mismatched_populations(tmp_path: Path) -> None:
    package = _package(tmp_path)
    data = json.loads((package / "metrics.json").read_text())
    data["evaluation"]["populations"]["actual_positive"] = 99
    (package / "metrics.json").write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(DetectionError, match="actual_positive"):
        load_detection_metrics(tmp_path)


def test_load_detection_metrics_rejects_invalid_unit(tmp_path: Path) -> None:
    _package(tmp_path, evaluation_unit="invalid")
    with pytest.raises(DetectionError, match="evaluation unit"):
        load_detection_metrics(tmp_path)


def test_load_detection_metrics_rejects_non_object(tmp_path: Path) -> None:
    path = _package(tmp_path)
    (path / "metrics.json").write_text("[]", encoding="utf-8")
    with pytest.raises(DetectionError, match="must be an object"):
        load_detection_metrics(tmp_path)


def test_load_detection_metrics_rejects_empty_repository(tmp_path: Path) -> None:
    with pytest.raises(DetectionError, match="No active detection metrics"):
        load_detection_metrics(tmp_path)
