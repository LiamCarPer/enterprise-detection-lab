from __future__ import annotations

import json
from pathlib import Path

import pytest

from edl.docs_check import _reject_duplicate_keys, check_links, check_style
from edl.errors import DetectionError
from edl.quality import upgrade_metrics


def test_quality_upgrade_non_list_limitations(tmp_path: Path) -> None:
    package = tmp_path / "detections" / "endpoint" / "x"
    package.mkdir(parents=True)
    (package / "meta.yaml").write_text(
        "id: DET-END-999\ndomain: endpoint\nstatus: tested\n", encoding="utf-8"
    )
    (package / "metrics.json").write_text(
        json.dumps(
            {
                "detection_id": "DET-END-999",
                "measured_at": "2026-12-01T00:00:00Z",
                "sample_size": 1,
                "precision": 1.0,
                "recall": 1.0,
                "false_positive_rate": 0.0,
                "latency_ms_p50": 1.0,
                "latency_ms_p95": 2.0,
                "method": "test",
                "limitations": "bad",
            }
        ),
        encoding="utf-8",
    )
    written = upgrade_metrics(tmp_path)
    assert written
    assert isinstance(json.loads(written[0].read_text())["limitations"], list)


def test_docs_more_branches(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text(
        "# T\n\n```mermaid\nflowchart LR\nA-->B\n```\n", encoding="utf-8"
    )
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "x.md").write_text(
        "# X\n\nmandiant and []() and [empty]()\n", encoding="utf-8"
    )
    assert any("employer term" in error for error in check_style(tmp_path))
    assert check_links(tmp_path) == []
    with pytest.raises(ValueError, match="duplicate JSON key"):
        _reject_duplicate_keys([("a", 1), ("a", 2)])


def test_replay_missing_samples(tmp_path: Path) -> None:
    (tmp_path / "telemetry" / "sources").mkdir(parents=True)
    (tmp_path / "telemetry" / "sources" / "x.yaml").write_text(
        "id: x\nsample_data:\n  path: missing.json\n", encoding="utf-8"
    )
    with pytest.raises(DetectionError, match="No source samples"):
        from edl.replay import generate_replay

        generate_replay(tmp_path)
    (tmp_path / "telemetry" / "sources" / "y.yaml").write_text("id: y\n", encoding="utf-8")
    with pytest.raises(DetectionError, match="No source samples"):
        from edl.replay import generate_replay

        generate_replay(tmp_path)
