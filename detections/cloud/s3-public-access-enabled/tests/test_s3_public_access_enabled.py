from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import unquote

PACKAGE = Path(__file__).resolve().parents[1]
FIXTURE_KINDS = ("positive", "negative", "benign")


def test_query_targets_s3_public_access_changes() -> None:
    query = json.dumps(json.loads((PACKAGE / "queries" / "opensearch.json").read_text()))
    assert "aws-cloudtrail" in query
    assert "s3.amazonaws.com" in query
    assert "PutBucketAcl" in query
    assert "PutBucketPolicy" in query
    assert "DeletePublicAccessBlock" in query
    assert '"s3_public_access": true' in query


def test_metadata_declares_attack_mapping() -> None:
    meta = (PACKAGE / "meta.yaml").read_text()
    assert "id: DET-CLD-006" in meta
    assert "source: aws-cloudtrail" in meta
    assert "T1530" in meta
    assert "status: tested" in meta


def test_fixtures_are_synthetic_and_complete() -> None:
    for kind in FIXTURE_KINDS:
        fixtures = json.loads((PACKAGE / "fixtures" / f"{kind}.json").read_text())
        assert len(fixtures) == 5
        assert all(item["synthetic"] is True for item in fixtures)
        assert all(item["source"] == "aws-cloudtrail" for item in fixtures)


def test_positive_fixtures_enable_public_access() -> None:
    fixtures = json.loads((PACKAGE / "fixtures" / "positive.json").read_text())
    for item in fixtures:
        event = item["event"]
        assert event["eventName"] in {
            "PutBucketAcl",
            "PutBucketPolicy",
            "DeletePublicAccessBlock",
            "PutPublicAccessBlock",
        }
        assert event["errorCode"] == ""
        serialized = unquote(json.dumps(event["requestParameters"]))
        assert (
            "public-read" in serialized
            or "AllUsers" in serialized
            or "Principal" in serialized
            or event["eventName"] == "DeletePublicAccessBlock"
            or "BlockPublicAcls" in serialized
        )
