from __future__ import annotations

import json
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]
FIXTURE_KINDS = ("positive", "negative", "benign")


def test_query_targets_lsass_memory_access() -> None:
    query = json.dumps(json.loads((PACKAGE / "queries" / "opensearch.json").read_text()))
    assert "sysmon" in query
    assert '"event_code": 10' in query
    assert "lsass.exe" in query
    assert '"credential_dump_access": true' in query


def test_metadata_declares_credential_access_mapping() -> None:
    meta = (PACKAGE / "meta.yaml").read_text()
    assert "id: DET-END-003" in meta
    assert "source: sysmon" in meta
    assert "T1003.001" in meta
    assert "status: tested" in meta


def test_fixtures_are_synthetic_and_complete() -> None:
    for kind in FIXTURE_KINDS:
        fixtures = json.loads((PACKAGE / "fixtures" / f"{kind}.json").read_text())
        assert len(fixtures) == 5
        assert all(item["synthetic"] is True for item in fixtures)
        assert all(item["source"] == "sysmon" for item in fixtures)


def test_positive_fixtures_target_lsass_with_memory_read() -> None:
    fixtures = json.loads((PACKAGE / "fixtures" / "positive.json").read_text())
    for item in fixtures:
        event = item["event"]
        assert event["EventID"] == 10
        assert event["TargetImage"].lower().endswith("\\lsass.exe")
        assert int(event["GrantedAccess"], 16) & 0x0010
