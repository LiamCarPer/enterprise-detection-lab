from __future__ import annotations

from pathlib import Path

import pytest

from edl.docs_check import _reject_duplicate_keys, check_links, check_style
from edl.errors import DetectionError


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
