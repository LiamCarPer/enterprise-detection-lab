from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path

from edl.quality import (
    EvidenceRecord,
    _load_evidence,
    _promotion_state,
    _review_state,
    load_evidence_profiles,
)


def _write(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


def test_evidence_states(tmp_path: Path) -> None:
    expected = "a" * 64
    assert (
        _load_evidence(tmp_path, "DET-END-001", "holdout", expected_corpus=expected).state
        == "not_executed"
    )
    path = tmp_path / "reports" / "evidence" / "DET-END-001" / "holdout.json"
    _write(
        path,
        {
            "status": "passed",
            "evaluator_version": "1.1.0",
            "corpus_sha256": expected,
            "executed_cases": 5,
            "applicable_cases": 5,
        },
    )
    assert (
        _load_evidence(tmp_path, "DET-END-001", "holdout", expected_corpus=expected).state
        == "passed"
    )
    _write(
        path,
        {
            "status": "passed",
            "evaluator_version": "0.9.0",
            "corpus_sha256": expected,
            "executed_cases": 5,
            "applicable_cases": 5,
        },
    )
    assert (
        _load_evidence(tmp_path, "DET-END-001", "holdout", expected_corpus=expected).state
        == "stale"
    )
    _write(
        path,
        {
            "status": "passed",
            "evaluator_version": "1.1.0",
            "corpus_sha256": "b" * 64,
            "executed_cases": 5,
            "applicable_cases": 5,
        },
    )
    assert (
        _load_evidence(tmp_path, "DET-END-001", "holdout", expected_corpus=expected).state
        == "stale"
    )
    _write(
        path,
        {
            "status": "passed",
            "evaluator_version": "1.1.0",
            "corpus_sha256": expected,
            "executed_cases": 2,
            "applicable_cases": 5,
        },
    )
    assert (
        _load_evidence(tmp_path, "DET-END-001", "holdout", expected_corpus=expected).state
        == "insufficient_evidence"
    )
    _write(
        path,
        {
            "status": "failed",
            "evaluator_version": "1.1.0",
            "corpus_sha256": expected,
            "executed_cases": 5,
            "applicable_cases": 5,
        },
    )
    assert (
        _load_evidence(tmp_path, "DET-END-001", "holdout", expected_corpus=expected).state
        == "failed"
    )
    _write(path, {"status": "not_applicable", "detail": "none"})
    assert (
        _load_evidence(tmp_path, "DET-END-001", "holdout", expected_corpus=expected).state
        == "not_applicable"
    )
    _write(path, {"status": "not_executed", "detail": "none"})
    assert (
        _load_evidence(tmp_path, "DET-END-001", "holdout", expected_corpus=expected).state
        == "not_executed"
    )


def test_review_and_promotion_states() -> None:
    today = date.today()
    assert _review_state((today + timedelta(days=10)).isoformat()) == "due"
    assert _review_state((today + timedelta(days=100)).isoformat()) == "current"
    assert _review_state((today - timedelta(days=1)).isoformat()) == "overdue"
    assert _review_state("bad") == "missing"
    passed = EvidenceRecord("passed", "ok", 1, 1)
    missing = EvidenceRecord("not_executed", "missing")
    state, reasons = _promotion_state("production", passed, passed, passed, passed, "current")
    assert state == "eligible"
    assert reasons == ()
    state, reasons = _promotion_state("production", passed, missing, passed, passed, "current")
    assert state == "blocked"
    assert any("holdout" in reason for reason in reasons)
    assert (
        _promotion_state("tested", passed, passed, passed, passed, "current")[0] == "not_candidate"
    )


def test_repository_profiles_are_complete() -> None:
    profiles = load_evidence_profiles()
    assert len(profiles) == 55
    assert sum(profile.promotion == "eligible" for profile in profiles) == 6
    assert sum(profile.holdout.state == "passed" for profile in profiles) == 6
    assert all(profile.mutation.state == "passed" for profile in profiles)
    assert all(profile.drift.state == "passed" for profile in profiles)
