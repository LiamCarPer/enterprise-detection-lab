from __future__ import annotations

from pathlib import Path

import pytest

from edl.activation import activate, rollback, verify_activation
from edl.errors import ValidationError


def test_activation_and_exact_rollback(tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    first = activate(
        "DET-TEST-001",
        "1.0.0",
        "sha256:" + "a" * 64,
        evidence="shadow:promote",
        approver="o",
        state_path=state,
    )
    verify_activation("DET-TEST-001", first.digest, state_path=state)
    second = activate(
        "DET-TEST-001",
        "1.1.0",
        "sha256:" + "b" * 64,
        evidence="shadow:promote",
        approver="o",
        state_path=state,
    )
    assert second.version == "1.1.0"
    restored = rollback("DET-TEST-001", state_path=state)
    assert restored.digest == first.digest
    verify_activation("DET-TEST-001", first.digest, state_path=state)
    with pytest.raises(ValidationError):
        verify_activation("DET-TEST-001", "sha256:" + "c" * 64, state_path=state)


def test_activation_requires_evidence_and_rejects_missing_targets(tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    with pytest.raises(ValidationError):
        activate(
            "DET-TEST-001",
            "1.0.0",
            "sha256:" + "a" * 64,
            evidence="stale",
            approver="o",
            state_path=state,
        )
    with pytest.raises(ValidationError):
        rollback("DET-TEST-001", state_path=state)
