from __future__ import annotations

from edl.ingest import (
    _int_value,
    _json_object,
    _sensitivity_label,
    classify_azure_activity,
    classify_gcp_audit,
    classify_okta_system_log,
    ingest_agent,
    load_agent_sources,
    normalize_aws_guardduty,
    normalize_azure_activity,
    normalize_gcp_audit,
)


def test_scalar_helpers() -> None:
    assert _int_value(5) == 5
    assert _int_value("5") == 5
    assert _int_value("x") is None
    assert _int_value(True) is None
    assert _sensitivity_label("Secret") == "high"
    assert _sensitivity_label("Confidential") == "medium"
    assert _sensitivity_label("Public") == "low"
    assert _sensitivity_label("Other") == "other"
    assert _sensitivity_label(None) is None


def test_json_object_branches() -> None:
    assert _json_object({"a": 1}) == {"a": 1}
    assert _json_object("not json") is None
    assert _json_object('"text"') is None
    assert _json_object(None) is None


def test_classifier_other_branches() -> None:
    assert classify_okta_system_log({"eventType": "unexpected"}) == "other"
    assert classify_azure_activity({"operationName": "x", "category": "Security"}) == "security"
    assert classify_azure_activity({"operationName": "x", "category": "other"}) == "other"
    assert classify_gcp_audit({"logName": "system_event"}) == "system_event"
    assert (
        classify_gcp_audit({"logName": "other", "protoPayload": {"methodName": "other"}}) == "other"
    )


def test_azure_assignment_from_request_body() -> None:
    import json

    raw = {
        "id": "x",
        "eventTimestamp": "2026-01-01T00:00:00Z",
        "operationName": "Microsoft.Authorization/roleAssignments/write",
        "caller": "a@example.test",
        "resultType": "Success",
        "properties": {"requestbody": json.dumps({"roleAssignmentType": "Eligible"})},
    }
    document = normalize_azure_activity(raw)
    assert document["role_assignment_type"] == "eligible"
    assert document["pim_eligible"] is True


def test_gcp_service_account_from_resource() -> None:
    raw = {
        "insertId": "x",
        "timestamp": "2026-01-01T00:00:00Z",
        "protoPayload": {
            "authenticationInfo": {"principalEmail": "a@example.test"},
            "methodName": "x",
            "resourceName": "projects/p/serviceAccounts/sa@p.iam.gserviceaccount.com",
            "status": {"code": 0},
        },
    }
    document = normalize_gcp_audit(raw)
    assert document["service_account"] == "sa@p.iam.gserviceaccount.com"


def test_guardduty_severity_branches() -> None:
    assert (
        normalize_aws_guardduty({"id": "x", "createdAt": "2026-01-01T00:00:00Z"}).get(
            "severity_label"
        )
        is None
    )
    assert (
        normalize_aws_guardduty(
            {"id": "x", "createdAt": "2026-01-01T00:00:00Z", "severity": 9.5}
        ).get("severity_label")
        == "critical"
    )


def test_agent_loader_and_ingest() -> None:
    assert [source.id for source in load_agent_sources()] == ["ai-agent-runtime"]
    results = ingest_agent(dry_run=True)
    assert results[0].source == "ai-agent-runtime"
    assert results[0].mode == "dry-run"
