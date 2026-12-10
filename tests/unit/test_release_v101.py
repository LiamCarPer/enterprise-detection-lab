from __future__ import annotations

import json
from pathlib import Path

import pytest

from edl.errors import ValidationError
from edl.release import build_manifest, verify_manifest


def _manifest() -> dict:
    return {
        "version": "1.1.0",
        "source_revision": "v1.1.0",
        "source_tree_digest": "a" * 64,
        "evidence": {"path": "evidence.json", "sha256": "b" * 64},
        "sources": 25,
        "detections": 55,
        "investigations": 16,
        "campaigns": 10,
        "hunts": 8,
        "playbooks": 3,
        "gates": [
            {"name": "make-check", "status": "passed"},
            {"name": "test-opensearch", "status": "passed"},
            {"name": "validate-strict", "status": "passed"},
            {"name": "docs-check", "status": "passed"},
        ],
        "artifacts": [{"path": "README.md", "sha256": "c" * 64}],
        "deploy": [],
        "rollback": [],
    }


def test_verify_manifest_is_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "README.md").write_text("# T\n", encoding="utf-8")
    (tmp_path / "evidence.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr("edl.release.ARTIFACTS", ("README.md",))
    monkeypatch.setattr(
        "edl.release.counts",
        lambda root: {
            "sources": 25,
            "detections": 55,
            "investigations": 16,
            "campaigns": 10,
            "hunts": 8,
            "playbooks": 3,
        },
    )
    monkeypatch.setattr("edl.release.source_tree_digest", lambda root: "a" * 64)
    monkeypatch.setattr("edl.release.verify_evidence", lambda path, root: [])
    monkeypatch.setattr(
        "edl.release.sha256_file", lambda path: "c" * 64 if path.name == "README.md" else "b" * 64
    )
    monkeypatch.setattr("edl.release.provenance_sha256", lambda path: "b" * 64)
    target = tmp_path / "manifest.json"
    target.write_text(json.dumps(_manifest()), encoding="utf-8")
    assert verify_manifest(target, tmp_path) == []
    (tmp_path / "README.md").unlink()
    assert any("artifact missing" in error for error in verify_manifest(target, tmp_path))
    (tmp_path / "README.md").write_text("# T\n", encoding="utf-8")
    (tmp_path / "evidence.json").unlink()
    assert any("evidence" in error for error in verify_manifest(target, tmp_path))


def test_verify_manifest_rejects_missing_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "README.md").write_text("# T\n", encoding="utf-8")
    (tmp_path / "evidence.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr("edl.release.ARTIFACTS", ("README.md",))
    monkeypatch.setattr(
        "edl.release.counts",
        lambda root: {
            "sources": 25,
            "detections": 55,
            "investigations": 16,
            "campaigns": 10,
            "hunts": 8,
            "playbooks": 3,
        },
    )
    monkeypatch.setattr("edl.release.source_tree_digest", lambda root: "a" * 64)
    monkeypatch.setattr("edl.release.verify_evidence", lambda path, root: [])
    monkeypatch.setattr(
        "edl.release.sha256_file", lambda path: "c" * 64 if path.name == "README.md" else "b" * 64
    )
    data = _manifest()
    data["gates"] = []
    target = tmp_path / "manifest.json"
    target.write_text(json.dumps(data), encoding="utf-8")
    assert any("required gate" in error for error in verify_manifest(target, tmp_path))


def test_build_manifest_requires_passing_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("edl.release.verify_evidence", lambda path, root: ["bad evidence"])
    with pytest.raises(ValidationError, match="bad evidence"):
        build_manifest(tmp_path, evidence_path=tmp_path / "evidence.json")
