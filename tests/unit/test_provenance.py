from __future__ import annotations

import json
from pathlib import Path

import pytest

from edl.errors import ValidationError
from edl.provenance import (
    REQUIRED_GATES,
    artifact_digests,
    build_evidence,
    environment_identity,
    run_gate,
    source_tree_digest,
    verify_evidence,
    write_evidence,
)


def _seed(root: Path) -> None:
    (root / "src" / "edl").mkdir(parents=True)
    (root / "src" / "edl" / "x.py").write_text("x = 1\n", encoding="utf-8")
    (root / "schemas").mkdir()
    (root / "schemas" / "x.json").write_text("{}", encoding="utf-8")
    (root / "telemetry" / "sources").mkdir(parents=True)
    (root / "telemetry" / "sources" / "x.yaml").write_text("id: x\n", encoding="utf-8")
    (root / "config").mkdir()
    (root / "config" / "x.yaml").write_text("version: 1\n", encoding="utf-8")
    (root / "detections" / "endpoint" / "x" / "fixtures").mkdir(parents=True)
    (root / "detections" / "endpoint" / "x" / "fixtures" / "positive.json").write_text(
        "[]", encoding="utf-8"
    )
    (root / "lab" / "datasets" / "synthetic" / "holdout").mkdir(parents=True)
    (root / "lab" / "datasets" / "manifest.yaml").write_text(
        "version: 1\ndatasets: []\n", encoding="utf-8"
    )
    (root / "lab" / "bootstrap" / "opensearch").mkdir(parents=True)
    (root / "uv.lock").write_text("lock", encoding="utf-8")
    (root / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / ".github" / "workflows" / "ci.yml").write_text("name: ci\n", encoding="utf-8")
    (root / "README.md").write_text("# T\n", encoding="utf-8")


def test_source_digest_is_deterministic_and_content_bound(tmp_path: Path) -> None:
    _seed(tmp_path)
    first = source_tree_digest(tmp_path)
    assert first == source_tree_digest(tmp_path)
    (tmp_path / "src" / "edl" / "x.py").write_text("x = 2\n", encoding="utf-8")
    assert source_tree_digest(tmp_path) != first
    assert set(artifact_digests(tmp_path)) >= {"source_modules", "dependency_lock", "compose"}
    assert environment_identity(tmp_path)["python"]


def test_gate_records_and_evidence_verification(tmp_path: Path) -> None:
    _seed(tmp_path)
    for name in REQUIRED_GATES:
        record = run_gate(name, "SAMPLE=1 true", root=tmp_path)
        assert record.status == "passed"
    failed = run_gate("failed", "false", root=tmp_path)
    assert failed.status == "failed"
    path, _ = write_evidence(tmp_path)
    assert verify_evidence(path, tmp_path) == []
    data = json.loads(path.read_text())
    data["source_tree_digest"] = "0" * 64
    path.write_text(json.dumps(data), encoding="utf-8")
    assert any("source tree" in error for error in verify_evidence(path, tmp_path))


def test_build_evidence_requires_gates(tmp_path: Path) -> None:
    _seed(tmp_path)
    with pytest.raises(ValidationError, match="Missing gate"):
        build_evidence(tmp_path)
