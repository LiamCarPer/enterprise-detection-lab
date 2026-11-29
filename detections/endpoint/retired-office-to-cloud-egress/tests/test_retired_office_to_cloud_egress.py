from __future__ import annotations

import json
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]


def test_retired_package_keeps_fixtures_and_query() -> None:
    meta = (PACKAGE / "meta.yaml").read_text()
    assert "id: DET-END-009" in meta
    assert "status: retired" in meta
    assert "replaced_by: DET-END-002" in meta
    for kind in ("positive", "negative", "benign"):
        fixtures = json.loads((PACKAGE / "fixtures" / f"{kind}.json").read_text())
        assert fixtures
        assert all(item["synthetic"] is True for item in fixtures)
    query = json.loads((PACKAGE / "queries" / "opensearch.json").read_text())
    assert "query" in query
