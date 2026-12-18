# Reviewer Guide

This guide orders the repository by question, not by directory. Each path names the
artifact to inspect and the report that proves it.

## Start here

1. [README](../README.md) for the problem, thesis, and current shape.
2. [Evidence index](evidence-index.md) for claim to artifact to test mappings.
3. [Repository status](../reports/repository-status.md) for generated counts.
4. [Threat model](threat-model.md) for assets, trust boundaries, attack paths, and gaps.

## Lifecycle and controls

Read [Lifecycle](lifecycle.md), [Quality](quality.md), and
[ADR 0005](adr/0005-replay-shadow.md). Inspect:

- `config/owners.yaml` for owners, backups, and review cadence.
- `reports/lifecycle.md` for state, owner, backup, and review date.
- `reports/detection-scorecards.md` for per-detection quality.
- `reports/detection-debt.md` for known gaps.
- `reports/shadow-evidence.md` for promotion evidence.
- `reports/correlation-audit.md` for tenant scope and attribution limits.

## Measurement and replay

Read [Quality](quality.md) and [Detection testing](detection-testing.md). Inspect:

- `reports/detection-metrics.md` for sample size, prevalence assumption, confidence
  intervals, latency, and limitations.
- `reports/backtest.md` for the 30-day replay, noisy rules, injected fixtures, and
  latency.
- `reports/drift-results.md` and `reports/telemetry-health.md` for drift classes and
  source health.
- `reports/counterfactual-results.md` for semantic predicate checks.
- `reports/agent-authority-assessment.md` and `reports/agent-authority-evaluation.md` for
  delegated authority, operation outcome, and evidence quality.
- `reports/workload-smoke.md`, `reports/streaming-smoke.md`, `reports/detection-health.md`,
  `reports/shadow-comparison.md`, and `reports/activation-state.md` for operational
  assurance.
- `lab/datasets/corpus.yaml` for corpus classes, versions, and digests.

## Adversary emulation

Read [Campaigns](campaigns.md). Inspect:

- `campaigns/cmp-*.yaml` for ordered steps, techniques, expected detections, evidence,
  and gap reasons.
- `reports/campaign-coverage.md` for strict and lenient rule-fixture support.
- `campaigns/instances/` and `reports/campaign-execution.md` for instance execution
  against independent ground truth.
- `reports/attack-navigator.json` for the three-state layer.

## Flagships

### Identity to SaaS OAuth and token theft

Inspect `detections/identity/`, `investigations/05-oauth-consent-grant/`, and
`campaigns/cmp-004.yaml`. The sequence covers risky sign-in, consent, scope, approved
application, mail, file, and Teams access.

### macOS infostealer to SaaS session theft and cloud

Inspect `telemetry/sources/macos-endpoint.yaml`, `detections/endpoint/macos-*`,
`investigations/15-macos-infostealer-saas-cloud/`, and `campaigns/cmp-005.yaml`. The
path is enterprise-focused and uses synthetic endpoint events.

### AI agent and MCP to non-human identity and data access

Inspect `telemetry/sources/ai-agent-runtime.yaml`, `config/agents.yaml`,
`detections/agent/`, `investigations/14-ai-agent-mcp-data-exfiltration/`, and
`campaigns/cmp-008.yaml`. The detections use observable tool, identity, secret, and data
events. They do not classify prompt text.

## Backends

Read [Backends](backends.md). Inspect `reports/backend-conformance.md` for the executed
OpenSearch, DuckDB, and Kusto slice, and the SPL and Elastic translation report.

## Hunts and investigations

Read [Hunts](hunts.md). Inspect `hunts/` for outcomes and `investigations/` for evidence,
timeline, response, lessons, and linked detections.

## Response and release

Read [Automation](automation.md) and [Release](release.md). Inspect `playbooks/`,
`src/edl/approvals.py`, `src/edl/approval_verifier.py`, `src/edl/response_state.py`,
`lab/keys/README.md`, `tests/unit/test_response_safety.py`, `release/manifest.json`,
`reports/release-deploy.json`, and `reports/release-rollback.json`.

## What not to infer

The repository does not prove production accuracy, complete ATT&CK coverage, live
adversary activity, or safe autonomous containment. See [Non-goals](non-goals.md).
