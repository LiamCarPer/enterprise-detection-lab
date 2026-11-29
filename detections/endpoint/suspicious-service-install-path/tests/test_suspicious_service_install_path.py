from __future__ import annotations

import json
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]
FIXTURE_KINDS = ("positive", "negative", "benign")


def test_query_targets_suspicious_service_installs() -> None:
    query = json.dumps(json.loads((PACKAGE / "queries" / "opensearch.json").read_text()))
    assert "windows-security" in query
    assert '"event_code": 7045' in query
    assert '"service_path_suspicious": true' in query


def test_metadata_declares_persistence_and_lateral_movement() -> None:
    meta = (PACKAGE / "meta.yaml").read_text()
    assert "id: DET-END-004" in meta
    assert "source: windows-security" in meta
    assert "T1543.003" in meta
    assert "T1021.002" in meta
    assert "status: tested" in meta


def test_fixtures_are_synthetic_and_complete() -> None:
    for kind in FIXTURE_KINDS:
        fixtures = json.loads((PACKAGE / "fixtures" / f"{kind}.json").read_text())
        assert len(fixtures) == 5
        assert all(item["synthetic"] is True for item in fixtures)
        assert all(item["source"] == "windows-security" for item in fixtures)


def test_positive_fixtures_use_suspicious_service_paths() -> None:
    fixtures = json.loads((PACKAGE / "fixtures" / "positive.json").read_text())
    for item in fixtures:
        event = item["event"]
        assert event["EventID"] == 7045
        path = event["ImagePath"].lower()
        assert (
            path.startswith("\\\\")
            or "\\windows\\temp\\" in path
            or "\\users\\public\\" in path
            or "\\appdata\\" in path
            or "\\temp\\" in path
        )
