from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from edl.cli import app
from edl.errors import AutomationError, DetectionError, ValidationError

runner = CliRunner()


def test_campaign_cli(tmp_path: Path) -> None:
    assert runner.invoke(app, ["campaign", "validate"]).exit_code == 0
    output = tmp_path / "campaigns.md"
    navigator = tmp_path / "navigator.json"
    result = runner.invoke(
        app, ["campaign", "report", "--output", str(output), "--navigator", str(navigator)]
    )
    assert result.exit_code == 0
    assert output.is_file() and navigator.is_file()
    assert (
        runner.invoke(
            app,
            [
                "campaign",
                "report",
                "--output",
                str(output),
                "--navigator",
                str(navigator),
                "--check",
            ],
        ).exit_code
        == 0
    )
    output.write_text("stale", encoding="utf-8")
    assert (
        runner.invoke(
            app,
            [
                "campaign",
                "report",
                "--output",
                str(output),
                "--navigator",
                str(navigator),
                "--check",
            ],
        ).exit_code
        == 1
    )
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(
        "edl.cli.load_campaigns", lambda root: (_ for _ in ()).throw(ValidationError("bad"))
    )
    assert runner.invoke(app, ["campaign", "validate"]).exit_code == 2
    monkeypatch.undo()


def test_hunt_cli(tmp_path: Path) -> None:
    assert runner.invoke(app, ["hunt", "validate"]).exit_code == 0
    output = tmp_path / "hunts.md"
    assert runner.invoke(app, ["hunt", "report", "--output", str(output)]).exit_code == 0
    assert output.is_file()
    assert runner.invoke(app, ["hunt", "report", "--output", str(output), "--check"]).exit_code == 0
    output.write_text("stale", encoding="utf-8")
    assert runner.invoke(app, ["hunt", "report", "--output", str(output), "--check"]).exit_code == 1


def test_playbook_cli(tmp_path: Path) -> None:
    assert runner.invoke(app, ["playbook", "validate"]).exit_code == 0
    assert runner.invoke(app, ["playbook", "list"]).exit_code == 0
    assert (
        runner.invoke(
            app,
            [
                "playbook",
                "issue",
                "--id",
                "PB-001",
                "--incident",
                "INC-2026-001",
                "--target-type",
                "identity",
                "--target-id",
                "analyst@example.test",
                "--approver",
                "x",
                "--role",
                "wrong",
            ],
        ).exit_code
        == 1
    )
    issued = runner.invoke(
        app,
        [
            "playbook",
            "issue",
            "--id",
            "PB-001",
            "--incident",
            "INC-2026-001",
            "--target-type",
            "identity",
            "--target-id",
            "analyst@example.test",
            "--approver",
            "x",
            "--role",
            "identity-incident-commander",
        ],
    )
    assert issued.exit_code == 0
    token = json.loads(issued.stdout)
    token_file = tmp_path / "token.json"
    token_file.write_text(json.dumps(token), encoding="utf-8")
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr("edl.cli.execute_playbook", lambda *a, **k: {"status": "simulated"})
    assert (
        runner.invoke(
            app, ["playbook", "run", "--id", "PB-001", "--token-file", str(token_file)]
        ).exit_code
        == 0
    )
    monkeypatch.setattr(
        "edl.cli.rollback_playbook", lambda *a, **k: {"status": "simulated_rolled_back"}
    )
    assert runner.invoke(app, ["playbook", "rollback", "--run-id", "x"]).exit_code == 0
    monkeypatch.setattr(
        "edl.cli.execute_playbook", lambda *a, **k: (_ for _ in ()).throw(AutomationError("bad"))
    )
    assert (
        runner.invoke(
            app, ["playbook", "run", "--id", "PB-001", "--token-file", str(token_file)]
        ).exit_code
        == 2
    )
    monkeypatch.undo()
    assert (
        runner.invoke(
            app, ["playbook", "run", "--id", "PB-999", "--token-file", str(token_file)]
        ).exit_code
        == 1
    )


def test_quality_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("edl.cli.recompute_derived_metrics", lambda root: [])
    assert runner.invoke(app, ["quality", "upgrade"]).exit_code == 0
    cards = tmp_path / "cards.md"
    debt = tmp_path / "debt.md"
    assert runner.invoke(app, ["quality", "scorecards", "--output", str(cards)]).exit_code == 0
    assert (
        runner.invoke(app, ["quality", "scorecards", "--output", str(cards), "--check"]).exit_code
        == 0
    )
    cards.write_text("stale", encoding="utf-8")
    assert (
        runner.invoke(app, ["quality", "scorecards", "--output", str(cards), "--check"]).exit_code
        == 1
    )
    assert runner.invoke(app, ["quality", "debt", "--output", str(debt)]).exit_code == 0
    assert runner.invoke(app, ["quality", "debt", "--output", str(debt), "--check"]).exit_code == 0
    debt.write_text("stale", encoding="utf-8")
    assert runner.invoke(app, ["quality", "debt", "--output", str(debt), "--check"]).exit_code == 1
    assert runner.invoke(app, ["quality", "summary"]).exit_code == 0


def test_lifecycle_cli(tmp_path: Path) -> None:
    output = tmp_path / "lifecycle.md"
    assert runner.invoke(app, ["lifecycle", "report", "--output", str(output)]).exit_code == 0
    assert output.is_file()
    assert runner.invoke(app, ["lifecycle", "owners"]).exit_code == 0


def test_cost_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("edl.cli.write_cost_model", lambda path: path)
    assert runner.invoke(app, ["cost", "report"]).exit_code == 0


def test_release_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("edl.cli.write_manifest", lambda *a, **k: Path("manifest.json"))
    monkeypatch.setattr("edl.cli.verify_manifest", lambda *a, **k: [])
    monkeypatch.setattr("edl.cli.deploy_release", lambda *a, **k: {"status": "simulated"})
    monkeypatch.setattr(
        "edl.cli.rollback_release", lambda *a, **k: {"status": "simulated_rolled_back"}
    )
    monkeypatch.setattr("edl.cli.write_changelog", lambda *a, **k: Path("CHANGELOG.md"))
    assert runner.invoke(app, ["release", "build"]).exit_code == 0
    assert runner.invoke(app, ["release", "verify"]).exit_code == 0
    assert runner.invoke(app, ["release", "deploy"]).exit_code == 0
    assert runner.invoke(app, ["release", "rollback"]).exit_code == 0
    assert runner.invoke(app, ["release", "changelog"]).exit_code == 0
    monkeypatch.setattr("edl.cli.verify_manifest", lambda *a, **k: ["bad"])
    assert runner.invoke(app, ["release", "verify"]).exit_code == 1
    monkeypatch.setattr(
        "edl.cli.deploy_release", lambda *a, **k: (_ for _ in ()).throw(ValidationError("bad"))
    )
    assert runner.invoke(app, ["release", "deploy"]).exit_code == 2


def test_translation_cli(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert runner.invoke(app, ["translation", "check"]).exit_code == 0
    monkeypatch.setattr("edl.cli.build_translations", lambda root: [])
    assert runner.invoke(app, ["translation", "build"]).exit_code == 0
    output = tmp_path / "translation.md"
    assert runner.invoke(app, ["translation", "report", "--output", str(output)]).exit_code == 0
    monkeypatch.setattr("edl.cli.validate_translations", lambda root: ["bad"])
    assert runner.invoke(app, ["translation", "check"]).exit_code == 1


def test_drift_cli(tmp_path: Path) -> None:
    drift = tmp_path / "drift.md"
    health = tmp_path / "health.md"
    assert runner.invoke(app, ["drift", "run", "--output", str(drift)]).exit_code == 0
    assert runner.invoke(app, ["drift", "run", "--output", str(drift), "--check"]).exit_code == 0
    drift.write_text("stale", encoding="utf-8")
    assert runner.invoke(app, ["drift", "run", "--output", str(drift), "--check"]).exit_code == 1
    assert runner.invoke(app, ["drift", "health", "--output", str(health)]).exit_code == 0
    assert (
        runner.invoke(app, ["drift", "health", "--output", str(health), "--check"]).exit_code == 0
    )
    health.write_text("stale", encoding="utf-8")
    assert (
        runner.invoke(app, ["drift", "health", "--output", str(health), "--check"]).exit_code == 1
    )


def test_backend_cli(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from edl.backends import ConformanceRow

    monkeypatch.setattr(
        "edl.cli.run_conformance",
        lambda root: (
            [ConformanceRow("DET-END-001", True, True, True, "ok")],
            [
                {
                    "detection_id": "DET-END-001",
                    "domain": "endpoint",
                    "opensearch": True,
                    "duckdb": True,
                    "kusto": True,
                }
            ],
        ),
    )
    output = tmp_path / "conf.md"
    assert runner.invoke(app, ["backend", "conformance", "--output", str(output)]).exit_code == 0
    monkeypatch.setattr(
        "edl.cli.run_conformance",
        lambda root: ([ConformanceRow("DET-END-001", True, False, True, "bad")], []),
    )
    assert runner.invoke(app, ["backend", "conformance", "--output", str(output)]).exit_code == 1
    monkeypatch.setattr(
        "edl.cli.run_conformance", lambda root: (_ for _ in ()).throw(DetectionError("bad"))
    )
    assert runner.invoke(app, ["backend", "conformance", "--output", str(output)]).exit_code == 2


def test_backtest_cli(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from edl.replay import BacktestRow

    monkeypatch.setattr("edl.cli.generate_replay", lambda root: [])
    monkeypatch.setattr(
        "edl.cli.run_backtest",
        lambda root: [BacktestRow("DET-END-001", "endpoint", 1, 0.1, 1.0, 2.0, 0)],
    )
    output = tmp_path / "backtest.md"
    manifest = tmp_path / "replay.json"
    assert (
        runner.invoke(
            app, ["backtest", "run", "--output", str(output), "--manifest", str(manifest)]
        ).exit_code
        == 0
    )
    monkeypatch.setattr(
        "edl.cli.run_backtest", lambda root: (_ for _ in ()).throw(DetectionError("bad"))
    )
    assert (
        runner.invoke(
            app, ["backtest", "run", "--output", str(output), "--manifest", str(manifest)]
        ).exit_code
        == 2
    )


def test_shadow_cli(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from edl.shadow import ShadowResult

    monkeypatch.setattr(
        "edl.cli.run_shadow",
        lambda detection_id: ShadowResult(detection_id, True, True, True, True, "ok"),
    )
    assert runner.invoke(app, ["shadow", "run", "--id", "DET-END-001"]).exit_code == 0
    assert runner.invoke(app, ["shadow", "run", "--id", "DET-END-001", "--json"]).exit_code == 0
    monkeypatch.setattr(
        "edl.cli.promote_detection",
        lambda detection_id: ShadowResult(detection_id, True, True, True, True, "ok"),
    )
    assert runner.invoke(app, ["shadow", "promote", "--id", "DET-END-001"]).exit_code == 1
    assert runner.invoke(app, ["shadow", "promote", "--id", "DET-END-001", "--yes"]).exit_code == 0
    monkeypatch.setattr("edl.cli.rollback_detection", lambda detection_id: None)
    assert runner.invoke(app, ["shadow", "rollback", "--id", "DET-END-001"]).exit_code == 0
    output = tmp_path / "shadow.md"
    assert runner.invoke(app, ["shadow", "report", "--output", str(output)]).exit_code == 0
    assert (
        runner.invoke(app, ["shadow", "report", "--output", str(output), "--check"]).exit_code == 0
    )
    output.write_text("stale", encoding="utf-8")
    assert (
        runner.invoke(app, ["shadow", "report", "--output", str(output), "--check"]).exit_code == 1
    )
    monkeypatch.setattr(
        "edl.cli.run_shadow", lambda detection_id: (_ for _ in ()).throw(DetectionError("bad"))
    )
    assert runner.invoke(app, ["shadow", "run", "--id", "DET-END-001"]).exit_code == 2


def test_ingest_agent_cli() -> None:
    result = runner.invoke(app, ["ingest", "agent", "--dry-run", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload[0]["source"] == "ai-agent-runtime"
    assert payload[0]["mode"] == "dry-run"
    assert runner.invoke(app, ["ingest", "agent", "--dry-run"]).exit_code == 0


def test_cli_error_paths(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from edl.drift import DriftResult
    from edl.shadow import ShadowResult

    monkeypatch.setattr("edl.cli.validate_campaigns", lambda *a, **k: ["bad"])
    assert runner.invoke(app, ["campaign", "validate"]).exit_code == 1
    monkeypatch.setattr(
        "edl.cli.load_campaigns", lambda root: (_ for _ in ()).throw(ValidationError("bad"))
    )
    assert runner.invoke(app, ["campaign", "report"]).exit_code == 2
    monkeypatch.setattr("edl.cli.validate_hunts", lambda *a, **k: ["bad"])
    assert runner.invoke(app, ["hunt", "validate"]).exit_code == 1
    monkeypatch.setattr(
        "edl.cli.load_hunts", lambda root: (_ for _ in ()).throw(ValidationError("bad"))
    )
    assert runner.invoke(app, ["hunt", "validate"]).exit_code == 2
    assert runner.invoke(app, ["hunt", "report"]).exit_code == 2
    monkeypatch.setattr(
        "edl.cli.load_playbooks", lambda root: (_ for _ in ()).throw(ValidationError("bad"))
    )
    assert runner.invoke(app, ["playbook", "validate"]).exit_code == 2
    monkeypatch.setattr("edl.cli.load_playbooks", lambda root: [])
    assert runner.invoke(app, ["playbook", "validate"]).exit_code == 1
    monkeypatch.setattr("edl.cli.load_playbooks", lambda root: [])
    assert (
        runner.invoke(
            app,
            [
                "playbook",
                "issue",
                "--id",
                "PB-001",
                "--incident",
                "INC-2026-001",
                "--target-type",
                "identity",
                "--target-id",
                "analyst@example.test",
                "--approver",
                "x",
                "--role",
                "y",
            ],
        ).exit_code
        == 1
    )
    monkeypatch.setattr(
        "edl.cli.recompute_derived_metrics",
        lambda root: (_ for _ in ()).throw(ValidationError("bad")),
    )
    assert runner.invoke(app, ["quality", "upgrade"]).exit_code == 2
    monkeypatch.setattr(
        "edl.cli.run_shadow",
        lambda detection_id: ShadowResult(detection_id, False, True, True, True, "bad"),
    )
    assert runner.invoke(app, ["shadow", "run", "--id", "DET-END-001"]).exit_code == 1
    monkeypatch.setattr(
        "edl.cli.promote_detection",
        lambda detection_id: (_ for _ in ()).throw(ValidationError("bad")),
    )
    assert runner.invoke(app, ["shadow", "promote", "--id", "DET-END-001", "--yes"]).exit_code == 2
    monkeypatch.setattr(
        "edl.cli.rollback_detection",
        lambda detection_id: (_ for _ in ()).throw(ValidationError("bad")),
    )
    assert runner.invoke(app, ["shadow", "rollback", "--id", "DET-END-001"]).exit_code == 2
    monkeypatch.setattr(
        "edl.cli.evaluate_drift",
        lambda root: [DriftResult("schema", "sysmon", False, "bad", ())],
    )
    assert runner.invoke(app, ["drift", "run", "--check"]).exit_code == 1
    monkeypatch.setattr(
        "edl.cli.build_translations", lambda root: (_ for _ in ()).throw(ValidationError("bad"))
    )
    assert runner.invoke(app, ["translation", "build"]).exit_code == 2
    monkeypatch.setattr(
        "edl.cli.rollback_release", lambda *a, **k: (_ for _ in ()).throw(ValidationError("bad"))
    )
    assert runner.invoke(app, ["release", "rollback"]).exit_code == 2
    assert runner.invoke(app, ["status", "report", "--json"]).exit_code == 0
    monkeypatch.setattr("edl.cli.check_all", lambda root: ["bad"])
    assert runner.invoke(app, ["docs", "check"]).exit_code == 1


def test_cli_stale_navigator(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    output = tmp_path / "campaigns.md"
    navigator = tmp_path / "navigator.json"
    assert (
        runner.invoke(
            app, ["campaign", "report", "--output", str(output), "--navigator", str(navigator)]
        ).exit_code
        == 0
    )
    navigator.write_text("stale", encoding="utf-8")
    assert (
        runner.invoke(
            app,
            [
                "campaign",
                "report",
                "--output",
                str(output),
                "--navigator",
                str(navigator),
                "--check",
            ],
        ).exit_code
        == 1
    )


def test_cli_playbook_seed_run_recover_state(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        "edl.cli.seed_synthetic_target", lambda *a, **k: ["identity:analyst@example.test"]
    )
    seeded = runner.invoke(
        app,
        [
            "playbook",
            "seed",
            "--target-type",
            "identity",
            "--target-id",
            "analyst@example.test",
        ],
    )
    assert seeded.exit_code == 0
    monkeypatch.setattr(
        "edl.cli.seed_synthetic_target",
        lambda *a, **k: (_ for _ in ()).throw(AutomationError("bad")),
    )
    assert (
        runner.invoke(
            app,
            [
                "playbook",
                "seed",
                "--target-type",
                "identity",
                "--target-id",
                "analyst@example.test",
            ],
        ).exit_code
        == 2
    )
    monkeypatch.setattr("edl.cli.inspect_state", lambda: {"version": 1})
    assert runner.invoke(app, ["playbook", "state"]).exit_code == 0
    monkeypatch.setattr(
        "edl.cli.inspect_state", lambda: (_ for _ in ()).throw(AutomationError("bad"))
    )
    assert runner.invoke(app, ["playbook", "state"]).exit_code == 2
    monkeypatch.setattr("edl.cli.recover_playbook_run", lambda run_id: {"run_id": run_id})
    assert runner.invoke(app, ["playbook", "recover", "--run-id", "r1"]).exit_code == 0
    monkeypatch.setattr("edl.cli.recover_incomplete_runs", lambda: [])
    assert runner.invoke(app, ["playbook", "recover"]).exit_code == 0
    monkeypatch.setattr(
        "edl.cli.recover_incomplete_runs",
        lambda: (_ for _ in ()).throw(AutomationError("bad")),
    )
    assert runner.invoke(app, ["playbook", "recover"]).exit_code == 2
    monkeypatch.setattr("edl.cli.execute_playbook", lambda *a, **k: {"status": "failed"})
    token_file = tmp_path / "token.json"
    token_file.write_text('{"token": "x"}', encoding="utf-8")
    assert (
        runner.invoke(
            app, ["playbook", "run", "--id", "PB-001", "--token-file", str(token_file)]
        ).exit_code
        == 2
    )
    monkeypatch.setattr("edl.cli.execute_playbook", lambda *a, **k: {"status": "completed"})
    assert (
        runner.invoke(
            app,
            [
                "playbook",
                "run",
                "--id",
                "PB-001",
                "--token-file",
                str(token_file),
                "--target-type",
                "identity",
            ],
        ).exit_code
        == 2
    )
    assert (
        runner.invoke(
            app,
            [
                "playbook",
                "run",
                "--id",
                "PB-001",
                "--token-file",
                str(token_file),
                "--target-type",
                "identity",
                "--target-id",
                "analyst@example.test",
                "--incident",
                "INC-1",
                "--actions",
                "A01",
                "--apply",
            ],
        ).exit_code
        == 0
    )


def test_cli_playbook_bad_token(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    token_file = tmp_path / "token.json"
    token_file.write_text("[]", encoding="utf-8")
    monkeypatch.setattr(
        "edl.cli.load_playbooks",
        lambda root: __import__("edl.automation", fromlist=["load_playbooks"]).load_playbooks(root),
    )
    assert (
        runner.invoke(
            app, ["playbook", "run", "--id", "PB-001", "--token-file", str(token_file)]
        ).exit_code
        == 2
    )


def test_cli_more_errors(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from edl.drift import DriftResult

    monkeypatch.setattr(
        "edl.cli.rollback_playbook", lambda run_id: (_ for _ in ()).throw(ValidationError("bad"))
    )
    assert runner.invoke(app, ["playbook", "rollback", "--run-id", "x"]).exit_code == 2
    output = tmp_path / "drift.md"
    monkeypatch.setattr(
        "edl.cli.evaluate_drift", lambda root: [DriftResult("schema", "sysmon", False, "bad", ())]
    )
    assert runner.invoke(app, ["drift", "run", "--output", str(output)]).exit_code == 0
    assert runner.invoke(app, ["drift", "run", "--output", str(output), "--check"]).exit_code == 1
    assert (
        runner.invoke(app, ["status", "report", "--output", str(tmp_path / "status.md")]).exit_code
        == 0
    )
    assert runner.invoke(app, ["docs", "check"]).exit_code == 0


def test_authority_cli_reports_are_current() -> None:
    assert runner.invoke(app, ["authority", "report", "--check"]).exit_code == 0
    assert runner.invoke(app, ["authority", "evaluate", "--check"]).exit_code == 0
