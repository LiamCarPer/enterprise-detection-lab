# Evidence Index

Each claim maps to an artifact, an executable check, and a report. A claim without all
three is treated as a gap.

| Claim | Artifact | Check | Report |
|---|---|---|---|
| Twenty-five telemetry contracts | `telemetry/sources/*.yaml` | `edl validate --strict`, `tests/integration/test_telemetry_contracts.py` | `docs/telemetry-matrix.md` |
| Normalization, deduplication, and idempotent replay | `src/edl/ingest.py` | `tests/unit/test_ingest.py`, `tests/lab/test_ingest_integration.py` | `reports/repository-status.md` |
| Fifty-five active detections plus one retired package | `detections/` | `make test-detections`, `tests/lab/test_detection_runner.py` | `reports/detection-metrics.md` |
| Twenty-six correlated or multi-event detections | `detections/*/*/meta.yaml` | `detections/*/tests/`, `tests/unit/test_correlation_audit.py` | `reports/correlation-audit.md` |
| Detection quality with prevalence and confidence intervals | `detections/*/metrics.json` | `edl quality scorecards`, `edl validate --strict` | `reports/detection-scorecards.md` |
| Recorded holdout, mutation, and drift evidence | `lab/datasets/synthetic/holdout/`, `reports/evidence/` | `edl quality evidence`, `edl shadow run` | `reports/shadow-evidence.md` |
| Thirty-day replay and backtest | `src/edl/replay.py` | `edl backtest run` | `reports/backtest.md` |
| Five drift classes detected | `src/edl/drift.py` | `edl drift run --check` | `reports/drift-results.md` |
| Source health mapped to dependent detections | `src/edl/drift.py` | `edl drift health --check` | `reports/telemetry-health.md` |
| Ten adversary campaigns with rule-fixture support math | `campaigns/*.yaml` | `edl campaign validate`, `edl campaign report` | `reports/campaign-coverage.md` |
| Ten executable campaign instances with independent ground truth | `campaigns/instances/*.yaml` | `edl campaign execute`, `tests/lab/test_campaign_instances.py` | `reports/campaign-execution.md` |
| Three-state ATT&CK Navigator layer | `src/edl/campaigns.py` | `edl campaign report` | `reports/attack-navigator.json` |
| Measured resource economics | `src/edl/economics.py`, `src/edl/streaming.py` | `edl cost measure`, `tests/unit/test_economics.py` | `reports/resource-economics.md` |
| macOS process attribution | `telemetry/sources/macos-endpoint.yaml`, `detections/endpoint/macos-browser-credential-store-access/` | `detections/endpoint/macos-browser-credential-store-access/tests/` | `detections/endpoint/macos-browser-credential-store-access/metrics.json` |
| OAuth authority lineage mapping | `src/edl/oauth_authority.py` | `edl authority oauth`, `tests/unit/test_oauth_authority.py` | `reports/oauth-authority-lineage.md` |
| Deepened hunts with intermediate queries and distributions | `hunts/hunt-001-*`, `hunts/hunt-004-*` | `edl hunt validate`, `edl hunt report` | `reports/hunt-results.md` |
| Native correlation conformance and semantic differential cases | `src/edl/correlation_conformance.py`, `detections/identity/sensitive-oauth-grant-then-app-mail-access/` | `edl backend correlation`, `tests/lab/test_correlation_conformance.py` | `reports/correlation-conformance.md` |
| Three executable backends | `src/edl/backends.py` | `make test-lab`, `edl backend conformance` | `reports/backend-conformance.md` |
| Two translated backends | `detections/*/queries/splunk.spl`, `elastic.json` | `edl translation check` | `reports/translation-report.md` |
| Authenticated, target-bound simulated response approvals | `src/edl/approvals.py`, `src/edl/approval_verifier.py`, `schemas/approval.schema.json`, `lab/keys/` | `tests/unit/test_response_safety.py` | `docs/automation.md` |
| Verifiable simulated response state machine | `src/edl/response_state.py`, `schemas/response-state.schema.json` | `edl playbook seed`, `edl playbook state`, `tests/unit/test_response_safety.py` | `docs/automation.md` |
| Response concurrency, partial failure, rollback, and recovery | `src/edl/automation.py`, `docs/automation.md` | `tests/unit/test_response_safety.py` | `docs/automation.md` |
| Three approval-gated playbooks | `playbooks/*.yaml` | `edl playbook validate`, `tests/unit/test_v1_core.py` | `reports/release-deploy.json` |
| Release manifest, deploy, and rollback | `release/manifest.json` | `edl release verify`, `edl release deploy`, `edl release rollback` | `reports/release-deploy.json`, `reports/release-rollback.json` |
| Sixteen investigations with evidence-linked claims and uncertainty states | `investigations/` | `make test-lab`, `tests/lab/test_investigations.py`, `edl validate --strict` | `reports/repository-status.md` |
| Eight hunts with outcomes | `hunts/` | `edl hunt validate` | `reports/hunt-results.md` |
| Exception lifecycle | `detections/exceptions.yaml` | `edl validate --strict` | `reports/lifecycle.md` |
| Owner and review-date coverage | `config/owners.yaml`, detection metadata | `edl validate --strict`, `edl lifecycle report` | `reports/lifecycle.md` |
| Rejected and retired artifacts | `detections/rejected.yaml`, `detections/endpoint/retired-office-to-cloud-egress/` | `edl validate --strict` | `docs/rejected-detections.md` |
| Corpus taxonomy and immutable digests | `lab/datasets/corpus.yaml` | `edl validate --strict`, `tests/unit/test_corpus.py` | `lab/datasets/corpus.yaml` |
| Six semantic counterfactual suites | `counterfactuals/*.yaml` | `edl counterfactual run`, `tests/lab/test_counterfactuals.py` | `reports/counterfactual-results.md` |
| Streaming workload, event-time replay, and recovery | `src/edl/workload.py`, `src/edl/streaming.py` | `edl workload run`, `edl stream run`, `tests/unit/test_streaming.py` | `reports/workload-smoke.md`, `reports/streaming-smoke.md` |
| Observability-aware detection health | `src/edl/health.py` | `edl health report`, `tests/unit/test_health.py` | `reports/detection-health.md` |
| Genuine shadow comparison and activation | `src/edl/shadow_eval.py`, `src/edl/activation.py`, `shadow/cases.yaml` | `edl shadow compare`, `edl activation show`, `tests/unit/test_activation.py` | `reports/shadow-comparison.md`, `reports/activation-state.md` |
| Agent authority lineage and assessment | `authority/scenarios/*.yaml`, `telemetry/sources/agent-*.yaml` | `edl authority report`, `edl authority evaluate`, `tests/lab/test_authority_lab.py` | `reports/agent-authority-assessment.md`, `reports/agent-authority-evaluation.md` |
| Cost and scale model | `src/edl/cost.py` | `edl cost report` | `reports/cost-model.md` |
| Clean-clone reproduction | `README.md`, `Makefile`, `pyproject.toml`, `uv.lock` | documented command sequence | `reports/repository-status.md` |
