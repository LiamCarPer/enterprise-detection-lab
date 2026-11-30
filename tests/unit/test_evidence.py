from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from edl import config
from edl.drift import DriftResult
from edl.evidence import (
    sync_metrics_from_evidence,
    write_drift_evidence,
    write_holdout_evidence,
    write_mutation_evidence,
)
from edl.holdout import HoldoutResult
from edl.mutations import MutationResult


@pytest.fixture()
def package_root(tmp_path: Path) -> Path:
    source = config.ROOT / "detections" / "endpoint" / "macos-unsigned-user-writable-execution"
    target = tmp_path / "detections" / "endpoint" / "macos"
    shutil.copytree(source, target)
    holdout = tmp_path / "lab" / "datasets" / "synthetic" / "holdout" / "DET-END-005.json"
    holdout.parent.mkdir(parents=True)
    holdout.write_text("[]", encoding="utf-8")
    return tmp_path


def test_write_holdout_evidence(package_root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "edl.evidence.run_holdout",
        lambda *a, **k: HoldoutResult("DET-END-005", 5, 3, 0, 0, 2, True),
    )
    path = write_holdout_evidence(package_root, "DET-END-005")
    data = json.loads(path.read_text())
    assert data["status"] == "passed"
    assert data["executed_cases"] == 5
    assert data["corpus_sha256"] == data["corpus_sha256"].strip()


def test_write_holdout_evidence_not_executed(package_root: Path) -> None:
    (package_root / "lab" / "datasets" / "synthetic" / "holdout" / "DET-END-005.json").unlink()
    path = write_holdout_evidence(package_root, "DET-END-005")
    data = json.loads(path.read_text())
    assert data["status"] == "not_executed"
    assert data["applicable_cases"] == 0


def test_write_mutation_and_drift_evidence(
    package_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "edl.evidence.run_mutations",
        lambda *a, **k: [
            MutationResult("DET-END-005", "a", True, True, "ok"),
            MutationResult("DET-END-005", "b", False, False, "skip"),
        ],
    )
    mutation = json.loads(write_mutation_evidence(package_root, "DET-END-005").read_text())
    assert mutation["status"] == "passed"
    assert mutation["executed_cases"] == 1
    assert mutation["applicable_cases"] == 1

    monkeypatch.setattr(
        "edl.evidence.evaluate_drift",
        lambda *a, **k: [
            DriftResult("schema", "macos-endpoint", True, "ok", ()),
            DriftResult("enum", "macos-endpoint", False, "n/a", (), applicable=False),
        ],
    )
    drift = json.loads(write_drift_evidence(package_root, "DET-END-005").read_text())
    assert drift["status"] == "passed"
    assert drift["applicable_cases"] == 1

    metrics_path = sync_metrics_from_evidence(package_root, "DET-END-005")
    metrics = json.loads(metrics_path.read_text())
    assert metrics["holdout_size"] == 0
    assert metrics["mutation_cases"] == 1
    assert metrics["drift_status"] == "clean"
