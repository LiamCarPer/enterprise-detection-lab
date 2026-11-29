from __future__ import annotations

import json
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]


def test_metadata_and_query_are_present() -> None:
    meta = (PACKAGE / "meta.yaml").read_text()
    assert "id: DET-CLD-008" in meta
    query = json.loads((PACKAGE / "queries" / "opensearch.json").read_text())
    assert "query" in query


def test_fixtures_are_synthetic_and_complete() -> None:
    for kind in ("positive", "negative", "benign"):
        fixtures = json.loads((PACKAGE / "fixtures" / f"{kind}.json").read_text())
        assert fixtures
        assert all(item["synthetic"] is True for item in fixtures)
