from __future__ import annotations

from pathlib import Path

from edl.corpus import (
    corpus_class_counts,
    corpus_summary,
    load_corpus_manifest,
    verify_corpus_manifest,
)


def test_repository_corpus_manifest_is_valid() -> None:
    assert verify_corpus_manifest() == []
    entries = load_corpus_manifest()
    assert len(entries) == 7
    classes = corpus_class_counts()
    assert classes["authoring"] == 1
    assert classes["regression"] == 1
    assert classes["synthetic_evaluation"] == 1
    assert classes["scenario"] == 1
    assert classes["authority_scenario"] == 1
    assert classes["independent_evaluation"] == 1
    assert classes["unseen_evaluation"] == 1
    summary = corpus_summary()
    assert summary["available"] == 5
    assert summary["not_executed"] == 2


def test_corpus_integrity_detects_changed_content(tmp_path: Path) -> None:
    source = Path("lab/datasets/corpus.yaml").read_text(encoding="utf-8")
    (tmp_path / "lab" / "datasets").mkdir(parents=True)
    (tmp_path / "lab" / "datasets" / "corpus.yaml").write_text(source, encoding="utf-8")
    (tmp_path / "detections").mkdir()
    (tmp_path / "detections" / "fixture.json").write_text("[]", encoding="utf-8")
    errors = verify_corpus_manifest(tmp_path)
    assert any("digest mismatch" in error for error in errors)
