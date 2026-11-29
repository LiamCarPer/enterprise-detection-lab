from __future__ import annotations

import json
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]
FIXTURE_KINDS = ("positive", "negative", "benign")


def test_query_targets_lambda_external_role() -> None:
    query = json.dumps(json.loads((PACKAGE / "queries" / "opensearch.json").read_text()))
    assert "aws-cloudtrail" in query
    assert "lambda.amazonaws.com" in query
    assert "CreateFunction" in query
    assert "UpdateFunctionConfiguration" in query
    assert '"function_role_external": true' in query


def test_metadata_declares_lambda_and_attack_mapping() -> None:
    meta = (PACKAGE / "meta.yaml").read_text()
    assert "id: DET-CLD-004" in meta
    assert "source: aws-cloudtrail" in meta
    assert "T1098" in meta
    assert "status: tested" in meta


def test_fixtures_are_synthetic_and_complete() -> None:
    for kind in FIXTURE_KINDS:
        fixtures = json.loads((PACKAGE / "fixtures" / f"{kind}.json").read_text())
        assert len(fixtures) == 5
        assert all(item["synthetic"] is True for item in fixtures)
        assert all(item["source"] == "aws-cloudtrail" for item in fixtures)


def test_positive_fixtures_use_external_execution_roles() -> None:
    fixtures = json.loads((PACKAGE / "fixtures" / "positive.json").read_text())
    for item in fixtures:
        event = item["event"]
        assert event["eventName"] in {"CreateFunction", "UpdateFunctionConfiguration"}
        assert event["errorCode"] == ""
        assert (
            "444455556666" in event["requestParameters"]["role"]
            or "555566667777" in event["requestParameters"]["role"]
        )
