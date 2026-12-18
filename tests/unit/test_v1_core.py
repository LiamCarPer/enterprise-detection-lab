from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from edl import config
from edl.automation import (
    execute_playbook,
    issue_approval,
    load_playbooks,
    rollback_playbook,
    run_path,
    seed_synthetic_target,
)
from edl.campaigns import (
    attack_navigator_layer,
    discover_campaigns,
    evaluate_campaigns,
    load_campaigns,
    render_campaign_report,
    results_from_metrics,
    validate_campaigns,
    write_attack_navigator,
    write_campaign_report,
)
from edl.cost import render_cost_model, write_cost_model
from edl.drift import (
    _shift_timestamp,
    evaluate_drift,
    render_drift_report,
    render_telemetry_health,
    telemetry_health,
    write_drift_report,
    write_telemetry_health,
)
from edl.errors import AutomationError, DetectionError
from edl.evaluation import wilson_interval
from edl.hunts import load_hunts, render_hunt_report, validate_hunts, write_hunt_report
from edl.lifecycle import (
    INVESTIGATION_STATES,
    load_owners,
    owner_ids,
    render_codeowners,
    render_lifecycle_report,
    validate_lifecycle,
    write_codeowners,
    write_lifecycle_report,
)
from edl.quality import (
    load_evidence_profiles,
    load_quality_metadata,
    quality_summary,
    recompute_derived_metrics,
    render_debt_register,
    render_scorecards,
    write_debt_register,
    write_scorecards,
)
from edl.release import (
    build_manifest,
    counts,
    deploy,
    rollback,
    verify_manifest,
    write_changelog,
)
from edl.translations import (
    build_translations,
    render_translation_report,
    translate_rule,
    validate_translations,
    write_translation_report,
)


def _write_owners(root: Path) -> None:
    (root / "config").mkdir(parents=True, exist_ok=True)
    shutil.copy(config.OWNERS_CONFIG, root / "config" / "owners.yaml")


def test_automation_issue_and_execute_round_trip(tmp_path: Path) -> None:
    playbook = load_playbooks()[0]
    target = {"type": "identity", "id": "analyst@example.test"}
    seed_synthetic_target("identity", target["id"], state_dir=tmp_path)
    token = issue_approval(
        playbook,
        incident_id="INC-2026-001",
        target=target,
        approved_by="responder",
        role=playbook.approval_role,
    )
    dry_run = execute_playbook(playbook, token, state_dir=tmp_path)
    assert dry_run["status"] == "planned"
    assert dry_run["dry_run"] is True
    assert dry_run["actions"][0]["status"] == "planned"
    applied = execute_playbook(playbook, token, dry_run=False, state_dir=tmp_path)
    assert applied["status"] == "completed"
    assert applied["actions"][0]["status"] == "completed"
    assert execute_playbook(playbook, token, dry_run=False, state_dir=tmp_path) == applied
    rolled = rollback_playbook(applied["run_id"], state_dir=tmp_path)
    assert rolled["status"] == "compensation_required"
    assert run_path(applied["run_id"], tmp_path).is_file()
    with pytest.raises(AutomationError, match="unknown playbook run"):
        rollback_playbook("missing", state_dir=tmp_path)


def test_automation_rejects_bad_tokens(tmp_path: Path) -> None:
    playbook = load_playbooks()[0]
    target = {"type": "identity", "id": "analyst@example.test"}
    seed_synthetic_target("identity", target["id"], state_dir=tmp_path)
    kwargs = {
        "incident_id": "INC-2026-001",
        "target": target,
        "approved_by": "responder",
        "role": playbook.approval_role,
    }
    with pytest.raises(AutomationError, match="not authorized"):
        issue_approval(playbook, **{**kwargs, "role": "wrong"})
    with pytest.raises(AutomationError, match="TTL"):
        issue_approval(playbook, **kwargs, ttl_seconds=1)
    token = issue_approval(playbook, **kwargs)
    raw = token["token"]
    head, payload, signature = raw.split(".")
    flipped = ("A" if signature[0] != "A" else "B") + signature[1:]
    tampered = f"{head}.{payload}.{flipped}"
    for broken, match in (
        (tampered, "signature"),
        ("not-a-jwt", "valid signed JWT"),
        ({"token": raw, "algorithm": "none"}, "algorithm"),
        ({"token": raw, "key_id": "unknown"}, "unknown synthetic key"),
        ({"token": raw, "extra": "x"}, "unexpected fields"),
    ):
        with pytest.raises(AutomationError, match=match):
            execute_playbook(playbook, broken, state_dir=tmp_path)
    with pytest.raises(AutomationError, match="target does not match"):
        execute_playbook(
            playbook,
            token,
            target={"type": "identity", "id": "other@example.test"},
            state_dir=tmp_path,
        )


def test_campaign_loading_and_coverage(tmp_path: Path) -> None:
    campaigns = load_campaigns()
    assert len(campaigns) == 10
    assert discover_campaigns(tmp_path) == []
    detection_ids, investigation_ids = set(), set()
    for path in (config.ROOT / "detections").glob("*/*/meta.yaml"):
        import yaml

        detection_ids.add(str(yaml.safe_load(path.read_text())["id"]))
    for path in (config.ROOT / "investigations").glob("*/meta.yaml"):
        import yaml

        investigation_ids.add(str(yaml.safe_load(path.read_text())["id"]))
    assert validate_campaigns(campaigns, detection_ids, investigation_ids) == []
    coverage = evaluate_campaigns(campaigns, results_from_metrics())
    assert len(coverage) == 10
    assert all(item.steps for item in coverage)
    report = render_campaign_report(coverage)
    assert "Strict rule-fixture support" in report
    write_campaign_report(tmp_path / "campaigns.md", coverage)
    assert (tmp_path / "campaigns.md").is_file()
    layer = attack_navigator_layer(campaigns)
    assert layer["techniques"]
    write_attack_navigator(tmp_path / "navigator.json", campaigns)
    assert (tmp_path / "navigator.json").is_file()


def test_campaign_validation_errors() -> None:
    from edl.campaigns import Campaign, CampaignStep

    step = CampaignStep("S01", "T1078", "desc", ("DET-XXX-999",), ("INV-999:e1",))
    campaign = Campaign("CMP-001", "name", "description", (step,), Path("x"))
    errors = validate_campaigns([campaign, campaign], set(), set())
    assert any("duplicate campaign" in error for error in errors)
    assert any("unknown detection" in error for error in errors)
    assert any("unknown investigation" in error for error in errors)


def test_cost_model_text(tmp_path: Path) -> None:
    text = render_cost_model()
    assert "Scale and Cost Model" in text
    assert "Sensitivity" in text
    target = write_cost_model(tmp_path / "cost.md")
    assert target.read_text() == text


def test_drift_suite_and_health(tmp_path: Path) -> None:
    results = evaluate_drift()
    assert {result.drift_class for result in results} == {
        "schema",
        "enum",
        "volume",
        "latency",
        "duplicate_identity",
    }
    assert all(result.detected for result in results if result.applicable)
    report = render_drift_report(results)
    assert "drift" in report.lower()
    write_drift_report(tmp_path / "drift.md", results)
    health = telemetry_health()
    assert len(health) == 25
    text = render_telemetry_health(health)
    assert "Telemetry Health" in text
    write_telemetry_health(tmp_path / "health.md")
    assert (tmp_path / "health.md").is_file()
    assert _shift_timestamp("not-a-time", 1) == "not-a-time"
    assert _shift_timestamp(1, 1) == 2


def test_hunts_render_and_validate(tmp_path: Path) -> None:
    hunts = load_hunts()
    assert len(hunts) == 8
    detection_ids = set()
    import yaml

    for path in (config.ROOT / "detections").glob("*/*/meta.yaml"):
        detection_ids.add(str(yaml.safe_load(path.read_text())["id"]))
    assert validate_hunts(hunts, detection_ids) == []
    report = render_hunt_report(hunts)
    assert "Converted: 4" in report
    write_hunt_report(tmp_path / "hunts.md", hunts)
    assert (tmp_path / "hunts.md").is_file()
    from edl.hunts import Hunt

    bad = Hunt(
        "HUNT-999", "title", "complete", "owner", "converted", None, ("x",), ("finding",), Path("x")
    )
    assert any("converted hunts require" in error for error in validate_hunts([bad], set()))
    bad2 = Hunt(
        "HUNT-998",
        "title",
        "complete",
        "owner",
        "negative",
        "DET-IDN-001",
        ("x",),
        ("finding",),
        Path("x"),
    )
    assert any("only valid for converted" in error for error in validate_hunts([bad2], set()))


def test_lifecycle_metadata_and_reports(tmp_path: Path) -> None:
    owners = load_owners()
    assert "detection-engineering" in owner_ids()
    assert owners.by_id["detection-engineering"].backup == "detection-platform"
    meta = {
        "status": "tested",
        "owner": "detection-engineering",
        "backup_owner": "detection-platform",
        "review_date": "2027-06-30",
    }
    assert validate_lifecycle(meta, owner_ids()) == []
    assert validate_lifecycle({**meta, "status": "unknown"}, owner_ids())
    assert validate_lifecycle({**meta, "owner": "missing"}, owner_ids())
    assert validate_lifecycle({**meta, "backup_owner": "missing"}, owner_ids())
    assert validate_lifecycle({**meta, "review_date": "2020-01-01"}, owner_ids())
    assert validate_lifecycle({**meta, "review_date": "bad"}, owner_ids())
    assert validate_lifecycle({**meta, "status": "deprecated"}, owner_ids())
    assert validate_lifecycle({**meta, "status": "retired"}, owner_ids())
    assert (
        validate_lifecycle(
            {**meta, "status": "published"}, owner_ids(), states=INVESTIGATION_STATES
        )
        == []
    )
    report = render_lifecycle_report()
    assert "Lifecycle Inventory" in report
    write_lifecycle_report(tmp_path / "lifecycle.md")
    assert (tmp_path / "lifecycle.md").is_file()
    codeowners = render_codeowners()
    assert "detections/" in codeowners
    write_codeowners(tmp_path)
    assert (tmp_path / ".github" / "CODEOWNERS").is_file()


def test_quality_helpers_and_reports(tmp_path: Path) -> None:
    assert wilson_interval(0, 0) is None
    bounds = wilson_interval(1, 1)
    assert bounds is not None and bounds[0] > 0.0
    with pytest.raises(DetectionError):
        wilson_interval(2, 1)
    profiles = load_evidence_profiles()
    assert len(profiles) == 55
    assert render_scorecards(profiles).startswith("# Detection Evidence Profiles")
    write_scorecards(tmp_path / "cards.md")
    assert (tmp_path / "cards.md").is_file()
    assert render_debt_register().startswith("# Detection Debt Register")
    write_debt_register(tmp_path / "debt.md")
    assert (tmp_path / "debt.md").is_file()
    summary = quality_summary()
    assert summary["active_detections"] == 55
    assert summary["lab_promoted"] == 6
    assert summary["eligible"] == 6
    assert summary["blocked"] == 0
    assert load_quality_metadata(
        config.ROOT / "detections" / "identity" / "risky-signin-single-factor" / "meta.yaml"
    )
    with pytest.raises(DetectionError):
        load_quality_metadata(tmp_path / "missing.yaml")


def test_recompute_derived_metrics_on_temp_repo(tmp_path: Path) -> None:
    package = tmp_path / "detections" / "identity" / "x"
    package.mkdir(parents=True)
    (package / "meta.yaml").write_text(
        "id: DET-IDN-999\ntitle: Test\ndomain: identity\nstatus: tested\n"
        "owner: detection-engineering\n",
        encoding="utf-8",
    )
    (package / "metrics.json").write_text(
        json.dumps(
            {
                "detection_id": "DET-IDN-999",
                "measured_at": "2026-11-30T00:00:00Z",
                "sample_size": 10,
                "evaluation_unit": "event",
                "precision": 1.0,
                "recall": 1.0,
                "false_positive_rate": 0.0,
                "latency_ms_p50": 1.0,
                "latency_ms_p95": 2.0,
                "method": "test",
                "limitations": ["small"],
                "evaluation": {
                    "schema_version": "2",
                    "unit": "event",
                    "corpus": {"id": "x", "sha256": "a" * 64},
                    "detector": {"id": "DET-IDN-999", "version": "1.0.0"},
                    "evaluator": {"version": "1.3.0"},
                    "sufficient_statistics": {
                        "true_positives": 5,
                        "false_positives": 1,
                        "true_negatives": 3,
                        "false_negatives": 1,
                    },
                    "populations": {
                        "actual_positive": 6,
                        "actual_negative": 4,
                        "predicted_positive": 6,
                    },
                    "candidate_query_hits": 6,
                    "completed_findings": 6,
                },
            }
        ),
        encoding="utf-8",
    )
    written = recompute_derived_metrics(tmp_path)
    assert len(written) == 1
    data = json.loads(written[0].read_text())
    assert data["precision"] == 5 / 6
    assert data["recall"] == 5 / 6
    assert data["false_positive_rate"] == 1 / 4
    assert data["confidence_intervals"]["precision"] is not None


def test_release_manifest_requires_evidence(tmp_path: Path) -> None:
    from edl.errors import ValidationError

    _write_owners(tmp_path)
    with pytest.raises(ValidationError, match="evidence"):
        build_manifest(evidence_path=tmp_path / "missing-evidence.json")
    assert counts()["detections"] == 55
    assert counts()["playbooks"] == 3
    assert verify_manifest(tmp_path / "missing.json")


def test_release_deploy_and_rollback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    manifest = {
        "version": "1.3.0",
        "source_revision": "v1.3.0",
        "source_tree_digest": "a" * 64,
        "evidence": {"path": "release/evidence/1.3.0/evidence.json", "sha256": "b" * 64},
        "sources": 25,
        "detections": 55,
        "investigations": 16,
        "campaigns": 10,
        "hunts": 8,
        "playbooks": 3,
        "gates": [{"name": "make-check", "status": "passed"}],
        "artifacts": [{"path": "README.md", "sha256": "c" * 64}],
        "deploy": ["verify"],
        "rollback": ["restore"],
    }
    target = tmp_path / "manifest.json"
    target.write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr("edl.release.verify_manifest", lambda *a, **k: [])
    deployed = deploy(target, root=tmp_path, dry_run=False)
    assert deployed["status"] == "simulated"
    assert deployed["source_tree_digest"] == "a" * 64
    rolled = rollback(target, root=tmp_path)
    assert rolled["status"] == "simulated_rolled_back"
    changelog = write_changelog(tmp_path / "CHANGELOG.md")
    assert "Changelog" in changelog.read_text()


def test_translations(tmp_path: Path) -> None:
    rule = (
        config.ROOT
        / "detections"
        / "endpoint"
        / "encoded-powershell-non-powershell-parent"
        / "rule.sigma.yml"
    )
    spl, lucene = translate_rule(rule)
    assert "powershell" in spl.lower()
    assert "powershell" in lucene.lower()
    written = build_translations(tmp_path)
    assert not written
    assert validate_translations(config.ROOT) == []
    assert "Sigma Translation" in render_translation_report()
    write_translation_report(tmp_path / "translation.md")
    assert (tmp_path / "translation.md").is_file()
    bad = tmp_path / "bad.yml"
    bad.write_text("not: a sigma rule", encoding="utf-8")
    with pytest.raises(DetectionError):
        translate_rule(bad)


def test_status_report(tmp_path: Path) -> None:
    from edl.status import render_status, repository_status, write_status

    status = repository_status()
    assert status["sources"] == 25
    assert status["active_detections"] == 55
    assert status["tested_detections"] == 49
    assert status["lab_promoted_detections"] == 6
    assert status["correlated_detections"] == 26
    assert status["campaigns"] == 10
    assert status["hunts"] == 8
    text = render_status(status)
    assert "Repository Status" in text
    target = write_status(tmp_path / "status.md")
    assert target.is_file()


def test_docs_checks_detect_problems(tmp_path: Path) -> None:
    from edl.docs_check import check_all, check_json_duplicates, check_links, check_style

    (tmp_path / "README.md").write_text(
        "# Test\n\n```mermaid\nflowchart LR\nA-->B\n```\n", encoding="utf-8"
    )
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "bad.md").write_text(
        "# Bad\u2014Title\n\nThis is a portfolio document. See [missing](missing.md).\n"
        "token ghp_abcdefghijklmnopqrstuvwxyz0123456789\n",
        encoding="utf-8",
    )
    (tmp_path / "schemas").mkdir()
    (tmp_path / "schemas" / "dup.json").write_text('{"a": 1, "a": 2}', encoding="utf-8")
    assert check_style(tmp_path)
    assert check_links(tmp_path)
    assert check_json_duplicates(tmp_path)
    assert check_all(tmp_path)
