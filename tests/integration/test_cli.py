from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from edl.cli import app
from edl.detection import BaselineResult, DetectionResult
from edl.errors import DetectionError, IngestError, LabError, ValidationError
from edl.lab import ServiceStatus
from edl.models import ArtifactResult, Issue, ValidationReport

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "edl 1.0.2" in result.stdout


def test_validate_existing_repository() -> None:
    result = runner.invoke(app, ["validate"])
    assert result.exit_code == 0
    assert "Validation Report" in result.stdout


def test_validate_json() -> None:
    result = runner.invoke(app, ["validate", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["ok"] is True
    assert payload["summary"]["detections"] >= 1


def test_report_json() -> None:
    result = runner.invoke(app, ["report", "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["summary"]["errors"] == 0


def test_new_detection_dry_run() -> None:
    result = runner.invoke(
        app,
        [
            "new",
            "detection",
            "--domain",
            "identity",
            "--slug",
            "test-detection",
            "--id",
            "DET-IDN-999",
            "--title",
            "Test Detection",
            "--dry-run",
        ],
    )
    assert result.exit_code == 0
    assert "Would create" in result.stdout


def test_new_investigation_dry_run() -> None:
    result = runner.invoke(
        app,
        [
            "new",
            "investigation",
            "--slug",
            "test-investigation",
            "--id",
            "INV-999",
            "--title",
            "Test Investigation",
            "--dry-run",
        ],
    )
    assert result.exit_code == 0
    assert "Would create" in result.stdout


def test_telemetry_matrix_write_and_check(tmp_path: Path) -> None:
    output = tmp_path / "telemetry-matrix.md"
    write_result = runner.invoke(app, ["telemetry", "matrix", "--output", str(output)])
    assert write_result.exit_code == 0
    assert output.exists()
    assert "Telemetry Matrix" in output.read_text()

    check_result = runner.invoke(
        app,
        ["telemetry", "matrix", "--check", "--output", str(output)],
    )
    assert check_result.exit_code == 0


def test_reset_requires_confirmation() -> None:
    result = runner.invoke(app, ["lab", "reset"])
    assert result.exit_code == 1
    assert "--yes" in result.stdout


def test_lab_help() -> None:
    result = runner.invoke(app, ["lab", "--help"])
    assert result.exit_code == 0
    assert "Local lab lifecycle" in result.stdout


def _failed_report() -> ValidationReport:
    result = ArtifactResult(
        artifact_type="detection",
        artifact_id="DET-IDN-001",
        path="detections/identity/oauth-consent",
        status="tested",
    )
    result.issues.append(
        Issue(
            code="test",
            message="forced failure",
            severity="error",
            artifact_type="detection",
            artifact_id="DET-IDN-001",
            path="detections/identity/oauth-consent",
        )
    )
    report = ValidationReport(artifacts=[result])
    report.recompute_summary()
    return report


def test_validate_handles_runtime_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_args: object, **_kwargs: object) -> None:
        raise ValidationError("cannot read repository")

    monkeypatch.setattr("edl.cli.validate_repository", fail)
    result = runner.invoke(app, ["validate"])
    assert result.exit_code == 2
    assert "cannot read repository" in result.stdout


def test_validate_exits_one_for_failed_report(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("edl.cli.validate_repository", lambda *a, **k: _failed_report())
    result = runner.invoke(app, ["validate"])
    assert result.exit_code == 1


def test_validate_json_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("edl.cli.validate_repository", lambda *a, **k: _failed_report())
    result = runner.invoke(app, ["validate", "--json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout)["ok"] is False


def test_report_rejects_unknown_format() -> None:
    result = runner.invoke(app, ["report", "--format", "xml"])
    assert result.exit_code == 2
    assert "--format must be" in result.stdout


def test_report_handles_runtime_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_args: object, **_kwargs: object) -> None:
        raise ValidationError("cannot read repository")

    monkeypatch.setattr("edl.cli.validate_repository", fail)
    result = runner.invoke(app, ["report"])
    assert result.exit_code == 2
    assert "cannot read repository" in result.stdout


def test_report_markdown_and_table() -> None:
    markdown = runner.invoke(app, ["report", "--format", "markdown"])
    assert markdown.exit_code == 0
    assert markdown.stdout.startswith("# Validation Report")

    table = runner.invoke(app, ["report"])
    assert table.exit_code == 0
    assert "Validation Report" in table.stdout


def test_report_exits_one_for_failed_report(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("edl.cli.validate_repository", lambda *a, **k: _failed_report())
    result = runner.invoke(app, ["report", "--format", "json"])
    assert result.exit_code == 1


def test_telemetry_matrix_handles_load_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def fail(_root: Path) -> None:
        raise ValidationError("bad source")

    monkeypatch.setattr("edl.cli.load_sources", fail)
    result = runner.invoke(
        app,
        ["telemetry", "matrix", "--output", str(tmp_path / "matrix.md")],
    )
    assert result.exit_code == 2
    assert "bad source" in result.stdout


def test_telemetry_matrix_detects_stale_output(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("edl.cli.load_sources", lambda _root: [])
    monkeypatch.setattr("edl.cli.matrix_is_current", lambda _path, _sources: False)
    result = runner.invoke(
        app,
        ["telemetry", "matrix", "--check", "--output", str(tmp_path / "matrix.md")],
    )
    assert result.exit_code == 1
    assert "stale" in result.stdout


def test_new_detection_reports_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(**_kwargs: object) -> None:
        raise ValidationError("invalid detection ID")

    monkeypatch.setattr("edl.cli.create_detection", fail)
    result = runner.invoke(
        app,
        [
            "new",
            "detection",
            "--domain",
            "identity",
            "--slug",
            "oauth-consent",
            "--id",
            "DET-BAD-001",
            "--title",
            "OAuth consent grant",
        ],
    )
    assert result.exit_code == 1
    assert "invalid detection ID" in result.stdout


def test_new_detection_created(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    target = tmp_path / "detections" / "identity" / "oauth-consent"
    monkeypatch.setattr("edl.cli.create_detection", lambda **_kwargs: target)
    result = runner.invoke(
        app,
        [
            "new",
            "detection",
            "--domain",
            "identity",
            "--slug",
            "oauth-consent",
            "--id",
            "DET-IDN-001",
            "--title",
            "OAuth consent grant",
        ],
    )
    assert result.exit_code == 0
    assert "Created" in result.stdout


def test_new_investigation_reports_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(**_kwargs: object) -> None:
        raise ValidationError("invalid investigation ID")

    monkeypatch.setattr("edl.cli.create_investigation", fail)
    result = runner.invoke(
        app,
        [
            "new",
            "investigation",
            "--slug",
            "identity-to-cloud",
            "--id",
            "BAD-001",
            "--title",
            "Identity to cloud",
        ],
    )
    assert result.exit_code == 1
    assert "invalid investigation ID" in result.stdout


def test_new_investigation_created(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    target = tmp_path / "investigations" / "identity-to-cloud"
    monkeypatch.setattr("edl.cli.create_investigation", lambda **_kwargs: target)
    result = runner.invoke(
        app,
        [
            "new",
            "investigation",
            "--slug",
            "identity-to-cloud",
            "--id",
            "INV-001",
            "--title",
            "Identity to cloud",
        ],
    )
    assert result.exit_code == 0
    assert "Created" in result.stdout


def test_lab_up_success_and_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("edl.cli.lab_controller.up", lambda: None)
    result = runner.invoke(app, ["lab", "up"])
    assert result.exit_code == 0
    assert "Lab is healthy" in result.stdout

    def fail() -> None:
        raise LabError("compose failed")

    monkeypatch.setattr("edl.cli.lab_controller.up", fail)
    result = runner.invoke(app, ["lab", "up"])
    assert result.exit_code == 2
    assert "compose failed" in result.stdout


def test_lab_down(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr("edl.cli.lab_controller.down", lambda: calls.append("down"))
    result = runner.invoke(app, ["lab", "down"])
    assert result.exit_code == 0
    assert calls == ["down"]
    assert "Lab stopped" in result.stdout


def test_lab_status_healthy_and_unhealthy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "edl.cli.lab_controller.status",
        lambda: [ServiceStatus("opensearch", "http://os", True, "green")],
    )
    result = runner.invoke(app, ["lab", "status"])
    assert result.exit_code == 0
    assert "healthy" in result.stdout

    monkeypatch.setattr(
        "edl.cli.lab_controller.status",
        lambda: [ServiceStatus("opensearch", "http://os", False, "red")],
    )
    result = runner.invoke(app, ["lab", "status"])
    assert result.exit_code == 1
    assert "unhealthy" in result.stdout


def test_lab_wait_success_and_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("edl.cli.lab_controller.wait", lambda **_kwargs: [])
    result = runner.invoke(app, ["lab", "wait", "--timeout", "1"])
    assert result.exit_code == 0
    assert "Lab is healthy" in result.stdout

    def fail(**_kwargs: object) -> None:
        raise LabError("timed out")

    monkeypatch.setattr("edl.cli.lab_controller.wait", fail)
    result = runner.invoke(app, ["lab", "wait"])
    assert result.exit_code == 1
    assert "timed out" in result.stdout


def test_lab_bootstrap_success_and_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("edl.cli.lab_controller.bootstrap", lambda: None)
    result = runner.invoke(app, ["lab", "bootstrap"])
    assert result.exit_code == 0
    assert "bootstrap complete" in result.stdout

    def fail() -> None:
        raise LabError("schema failed")

    monkeypatch.setattr("edl.cli.lab_controller.bootstrap", fail)
    result = runner.invoke(app, ["lab", "bootstrap"])
    assert result.exit_code == 2
    assert "schema failed" in result.stdout


def test_lab_reset_with_confirmation(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr("edl.cli.lab_controller.reset", lambda: calls.append("reset"))
    result = runner.invoke(app, ["lab", "reset", "--yes"])
    assert result.exit_code == 0
    assert calls == ["reset"]
    assert "Volumes deleted" in result.stdout


def test_lab_logs_forwards_arguments(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str | None, bool]] = []
    monkeypatch.setattr(
        "edl.cli.lab_controller.logs",
        lambda *, service, follow: calls.append((service, follow)),
    )
    result = runner.invoke(app, ["lab", "logs", "opensearch", "--no-follow"])
    assert result.exit_code == 0
    assert calls == [("opensearch", False)]


def test_ingest_identity_dry_run() -> None:
    result = runner.invoke(app, ["ingest", "identity", "--dry-run"])
    assert result.exit_code == 0
    assert "Identity Telemetry Ingest" in result.stdout
    assert "entra-signin" in result.stdout
    assert "entra-audit" in result.stdout
    assert "dry-run" in result.stdout


def test_ingest_identity_json() -> None:
    result = runner.invoke(app, ["ingest", "identity", "--dry-run", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert [item["source"] for item in payload] == [
        "entra-signin",
        "entra-audit",
        "okta-system-log",
    ]
    assert all(item["dry_run"] for item in payload)
    assert all(item["mode"] == "dry-run" for item in payload)


def test_ingest_identity_source_filter() -> None:
    result = runner.invoke(
        app,
        ["ingest", "identity", "--source", "entra-signin", "--dry-run", "--json"],
    )
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert [item["source"] for item in payload] == ["entra-signin"]


def test_ingest_identity_reports_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_args: object, **_kwargs: object) -> None:
        raise IngestError("unknown source")

    monkeypatch.setattr("edl.cli.run_ingest_domain", fail)
    result = runner.invoke(app, ["ingest", "identity", "--dry-run"])
    assert result.exit_code == 2
    assert "unknown source" in result.stdout


def test_ingest_identity_rejects_zero_batch_size() -> None:
    result = runner.invoke(
        app,
        ["ingest", "identity", "--dry-run", "--batch-size", "0"],
    )
    assert result.exit_code == 2


def test_ingest_endpoint_dry_run() -> None:
    result = runner.invoke(app, ["ingest", "endpoint", "--dry-run"])
    assert result.exit_code == 0
    assert "Endpoint Telemetry Ingest" in result.stdout
    assert "sysmon" in result.stdout
    assert "windows" in result.stdout
    assert "dry-run" in result.stdout


def test_ingest_endpoint_json() -> None:
    result = runner.invoke(app, ["ingest", "endpoint", "--dry-run", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert [item["source"] for item in payload] == ["sysmon", "windows-security", "macos-endpoint"]
    assert payload[0]["indices"] == ["edl-events-sysmon-2026.11.01"]
    assert payload[1]["indices"] == ["edl-events-windows-security-2026.11.01"]
    assert payload[2]["indices"] == ["edl-events-macos-endpoint-2026.11.30"]


def test_ingest_endpoint_source_filter() -> None:
    result = runner.invoke(
        app,
        ["ingest", "endpoint", "--source", "windows-security", "--dry-run", "--json"],
    )
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert [item["source"] for item in payload] == ["windows-security"]


def test_ingest_cloud_dry_run() -> None:
    result = runner.invoke(app, ["ingest", "cloud", "--dry-run"])
    assert result.exit_code == 0
    assert "Cloud Telemetry Ingest" in result.stdout
    assert "aws-cloudtrail" in result.stdout
    assert "dry-run" in result.stdout


def test_ingest_cloud_json() -> None:
    result = runner.invoke(app, ["ingest", "cloud", "--dry-run", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert [item["source"] for item in payload] == [
        "aws-cloudtrail",
        "azure-activity",
        "gcp-audit",
        "aws-guardduty",
    ]
    assert payload[0]["indices"] == ["edl-events-aws-cloudtrail-2026.11.01"]
    assert payload[1]["indices"] == ["edl-events-azure-activity-2026.11.30"]
    assert payload[2]["indices"] == ["edl-events-gcp-audit-2026.11.30"]
    assert payload[3]["indices"] == ["edl-events-aws-guardduty-2026.11.30"]


def _detection_result(passed: bool = True) -> DetectionResult:
    false_positives = 0 if passed else 1
    return DetectionResult(
        detection_id="DET-END-000",
        title="Reference Detection",
        path=Path("detections/endpoint/_template"),
        sample_size=3,
        positive_count=1,
        negative_count=1,
        benign_count=1,
        true_positives=1,
        false_negatives=0,
        false_positives=false_positives,
        true_negatives=2 - false_positives,
        precision=1.0 if passed else 0.5,
        recall=1.0,
        false_positive_rate=0.0 if passed else 0.5,
        latency_ms_p50=1.0,
        latency_ms_p95=2.0,
        matched_ids=("positive-001",),
        missed_ids=(),
        false_positive_ids=() if passed else ("benign-001",),
    )


def test_detection_test_table(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("edl.cli.run_detections", lambda *a, **k: [_detection_result()])
    result = runner.invoke(app, ["detection", "test", "--id", "DET-END-000"])
    assert result.exit_code == 0
    assert "Detection Fixture Replay" in result.stdout
    assert "DET-END-000" in result.stdout
    assert "passed" in result.stdout


def test_detection_test_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("edl.cli.run_detections", lambda *a, **k: [_detection_result()])
    result = runner.invoke(app, ["detection", "test", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload[0]["detection_id"] == "DET-END-000"
    assert payload[0]["passed"] is True


def test_detection_test_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "edl.cli.run_detections",
        lambda *a, **k: [_detection_result(passed=False)],
    )
    result = runner.invoke(app, ["detection", "test"])
    assert result.exit_code == 1
    assert "failed" in result.stdout


def test_detection_test_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_args: object, **_kwargs: object) -> None:
        raise DetectionError("OpenSearch unavailable")

    monkeypatch.setattr("edl.cli.run_detections", fail)
    result = runner.invoke(app, ["detection", "test"])
    assert result.exit_code == 2
    assert "OpenSearch unavailable" in result.stdout


def test_detection_test_forwards_write_metrics(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    def fake(*_args: object, **kwargs: object) -> list[DetectionResult]:
        captured.update(kwargs)
        return [_detection_result()]

    monkeypatch.setattr("edl.cli.run_detections", fake)
    result = runner.invoke(
        app,
        [
            "detection",
            "test",
            "--write-metrics",
            "--latency-runs",
            "2",
            "--include-templates",
        ],
    )
    assert result.exit_code == 0
    assert captured["write_metrics"] is True
    assert captured["latency_runs"] == 2
    assert captured["include_templates"] is True


def test_detection_report_write_and_check(tmp_path: Path) -> None:
    output = tmp_path / "detection-metrics.md"
    write_result = runner.invoke(app, ["detection", "report", "--output", str(output)])
    assert write_result.exit_code == 0
    assert output.exists()
    assert "Detection Metrics" in output.read_text()

    check_result = runner.invoke(
        app,
        ["detection", "report", "--check", "--output", str(output)],
    )
    assert check_result.exit_code == 0

    output.write_text("stale", encoding="utf-8")
    stale_result = runner.invoke(
        app,
        ["detection", "report", "--check", "--output", str(output)],
    )
    assert stale_result.exit_code == 1
    assert "stale" in stale_result.stdout


def test_detection_report_handles_load_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(_root: Path) -> None:
        raise DetectionError("metrics unavailable")

    monkeypatch.setattr("edl.cli.load_detection_metrics", fail)
    result = runner.invoke(app, ["detection", "report"])
    assert result.exit_code == 2
    assert "metrics unavailable" in result.stdout


def _baseline_result() -> BaselineResult:
    return BaselineResult(
        detection_id="DET-END-001",
        dataset=Path("lab/datasets/synthetic/benign-baseline/endpoint.json"),
        sample_size=20,
        matched_count=8,
        false_positive_rate=0.4,
        latency_ms_p50=1.0,
        latency_ms_p95=2.0,
        matched_ids=tuple(f"baseline-{index:03d}" for index in range(1, 9)),
    )


def test_detection_baseline_table(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("edl.cli.run_baseline", lambda *a, **k: _baseline_result())
    result = runner.invoke(
        app,
        [
            "detection",
            "baseline",
            "--id",
            "DET-END-001",
            "--dataset",
            "lab/datasets/synthetic/benign-baseline/endpoint.json",
        ],
    )
    assert result.exit_code == 0
    assert "Benign Baseline Evaluation" in result.stdout
    assert "0.40" in result.stdout


def test_detection_baseline_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("edl.cli.run_baseline", lambda *a, **k: _baseline_result())
    result = runner.invoke(
        app,
        [
            "detection",
            "baseline",
            "--id",
            "DET-END-001",
            "--dataset",
            "lab/datasets/synthetic/benign-baseline/endpoint.json",
            "--json",
        ],
    )
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["matched_count"] == 8
    assert payload["false_positive_rate"] == 0.4


def test_detection_baseline_handles_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_args: object, **_kwargs: object) -> None:
        raise DetectionError("baseline unavailable")

    monkeypatch.setattr("edl.cli.run_baseline", fail)
    result = runner.invoke(
        app,
        [
            "detection",
            "baseline",
            "--id",
            "DET-END-001",
            "--dataset",
            "baseline.json",
        ],
    )
    assert result.exit_code == 2
    assert "baseline unavailable" in result.stdout


def test_detection_baseline_forwards_options(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    def fake(*_args: object, **kwargs: object) -> BaselineResult:
        captured.update(kwargs)
        return _baseline_result()

    monkeypatch.setattr("edl.cli.run_baseline", fake)
    result = runner.invoke(
        app,
        [
            "detection",
            "baseline",
            "--id",
            "DET-END-001",
            "--dataset",
            "baseline.json",
            "--query",
            "queries/opensearch-before.json",
            "--latency-runs",
            "2",
        ],
    )
    assert result.exit_code == 0
    assert captured["query_path"] == Path("queries/opensearch-before.json")
    assert captured["latency_runs"] == 2


def test_ingest_saas_dry_run() -> None:
    result = runner.invoke(app, ["ingest", "saas", "--dry-run"])
    assert result.exit_code == 0
    assert "SaaS Telemetry Ingest" in result.stdout
    assert "m365-audit" in result.stdout
    assert "github-audit" in result.stdout
    assert "exchange-mess" in result.stdout
    assert "dry-run" in result.stdout


def test_ingest_saas_json() -> None:
    result = runner.invoke(app, ["ingest", "saas", "--dry-run", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert [item["source"] for item in payload] == [
        "m365-audit",
        "github-audit",
        "exchange-message-trace",
        "m365-dlp",
        "servicenow-approval",
    ]
    assert payload[0]["indices"] == [
        "edl-events-m365-audit-2026.11.01",
        "edl-events-m365-audit-2026.11.23",
        "edl-events-m365-audit-2026.11.25",
    ]
    assert payload[1]["indices"] == ["edl-events-github-audit-2026.11.25"]
    assert payload[2]["indices"] == [
        "edl-events-exchange-message-trace-2026.11.01",
        "edl-events-exchange-message-trace-2026.11.20",
    ]
    assert payload[3]["indices"] == [
        "edl-events-m365-dlp-2026.11.01",
        "edl-events-m365-dlp-2026.11.02",
        "edl-events-m365-dlp-2026.11.03",
        "edl-events-m365-dlp-2026.11.04",
        "edl-events-m365-dlp-2026.11.05",
        "edl-events-m365-dlp-2026.11.06",
        "edl-events-m365-dlp-2026.11.20",
    ]
    assert payload[4]["indices"] == [
        "edl-events-servicenow-approval-2026.11.20",
        "edl-events-servicenow-approval-2026.11.21",
        "edl-events-servicenow-approval-2026.11.22",
    ]


def test_ingest_network_dry_run() -> None:
    result = runner.invoke(app, ["ingest", "network", "--dry-run"])
    assert result.exit_code == 0
    assert "Network Telemetry Ingest" in result.stdout
    assert "zeek" in result.stdout
    assert "suricata" in result.stdout
    assert "dry-run" in result.stdout


def test_ingest_network_json() -> None:
    result = runner.invoke(app, ["ingest", "network", "--dry-run", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert [item["source"] for item in payload] == ["zeek", "suricata"]
    assert payload[0]["indices"] == ["edl-events-zeek-2026.11.25"]
    assert payload[1]["indices"] == ["edl-events-suricata-2026.11.25"]


def test_ingest_kubernetes_dry_run() -> None:
    result = runner.invoke(app, ["ingest", "kubernetes", "--dry-run"])
    assert result.exit_code == 0
    assert "Kubernetes Telemetry Ingest" in result.stdout
    assert "dry-run" in result.stdout
    assert "dry-run" in result.stdout


def test_ingest_kubernetes_json() -> None:
    result = runner.invoke(app, ["ingest", "kubernetes", "--dry-run", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert [item["source"] for item in payload] == ["kubernetes-audit", "falco"]
    assert payload[0]["indices"] == ["edl-events-kubernetes-audit-2026.11.25"]
    assert payload[1]["indices"] == ["edl-events-falco-2026.11.25"]
