from __future__ import annotations

import json
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]
FIXTURE_KINDS = ("positive", "negative", "benign")


def test_query_targets_unapproved_lambda_code() -> None:
    query = json.dumps(json.loads((PACKAGE / "queries" / "opensearch.json").read_text()))
    assert "aws-cloudtrail" in query
    assert "lambda.amazonaws.com" in query
    assert "CreateFunction" in query
    assert "UpdateFunctionCode" in query
    assert '"function_code_approved": false' in query


def test_metadata_declares_code_provenance() -> None:
    meta = (PACKAGE / "meta.yaml").read_text()
    assert "id: DET-CLD-007" in meta
    assert "source: aws-cloudtrail" in meta
    assert "T1525" in meta
    assert "status: tested" in meta


def test_fixtures_are_synthetic_and_complete() -> None:
    for kind in FIXTURE_KINDS:
        fixtures = json.loads((PACKAGE / "fixtures" / f"{kind}.json").read_text())
        assert len(fixtures) == 5
        assert all(item["synthetic"] is True for item in fixtures)
        assert all(item["source"] == "aws-cloudtrail" for item in fixtures)


def test_positive_fixtures_use_unapproved_sources() -> None:
    fixtures = json.loads((PACKAGE / "fixtures" / "positive.json").read_text())
    for item in fixtures:
        event = item["event"]
        assert event["eventName"] in {"CreateFunction", "UpdateFunctionCode"}
        assert event["errorCode"] == ""
        code = event["requestParameters"]["code"]
        assert code.get("s3Bucket") != "lab-code"
        assert not code.get("imageUri", "").startswith(
            "123456789012.dkr.ecr.eu-west-1.amazonaws.com"
        )
