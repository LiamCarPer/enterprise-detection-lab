# Capability Matrix

This matrix tracks the engineering capabilities implemented in the repository and the
artifacts that provide evidence for each one. A capability is **Complete** only when the
artifact exists, is tested, and can be inspected.

## Status meanings

| Status | Meaning |
|---|---|
| **Complete** | Artifact exists, tests pass, and the behavior is documented. |
| **Tested** | Detection fixtures pass the replay runner; deployment validation is pending. |
| **In progress** | Part of the artifact exists; the remaining work is identified. |
| **Planned** | Not implemented yet. |

## Matrix

| Capability | Evidence | Artifacts | Status |
|---|---|---|---|
| **Telemetry contracts** | Source fields, event time, ingest time, deduplication, required fields, latency, retention, cost, and known gaps | `telemetry/sources/`, `docs/telemetry-matrix.md` | Complete |
| **Identity telemetry** | Entra and Okta normalization, UTC enforcement, deterministic IDs, idempotent replay | `src/edl/ingest.py`, `lab/datasets/synthetic/entra-*`, `lab/datasets/synthetic/okta-system-log` | Complete |
| **Endpoint telemetry** | Sysmon, Windows Security, and macOS EndpointSecurity-style normalization and per-event classification | `src/edl/ingest.py`, `lab/datasets/synthetic/sysmon`, `lab/datasets/synthetic/windows-security`, `lab/datasets/synthetic/macos-endpoint` | Complete |
| **Cloud telemetry** | CloudTrail, Azure Activity, GCP Audit, and GuardDuty normalization and replay | `telemetry/sources/aws-cloudtrail.yaml`, `azure-activity.yaml`, `gcp-audit.yaml`, `aws-guardduty.yaml` | Complete |
| **SaaS telemetry** | Microsoft 365, GitHub, Exchange message trace, Purview DLP, and ServiceNow normalization | `src/edl/ingest.py`, `telemetry/sources/` | Complete |
| **Network telemetry** | Zeek and Suricata normalization and replay | `telemetry/sources/zeek.yaml`, `suricata.yaml` | Complete |
| **Kubernetes telemetry** | Kubernetes audit and Falco normalization and replay | `telemetry/sources/kubernetes-audit.yaml`, `falco.yaml` | Complete |
| **AI agent telemetry** | Agent sessions, tool invocations, content trust, secret access, identity change, and data transfer | `telemetry/sources/ai-agent-runtime.yaml`, `config/agents.yaml` | Complete |
| **Detection engineering** | 55 active packages (49 tested-only, 6 lab-promoted) plus 1 retired package, each with metadata, Sigma, native query, fixtures, tests, runbook, metrics, and notes | `detections/`, `schemas/detection.schema.json` | Complete |
| **Detection validation** | Positive, negative, benign, holdout, mutation, backend, and replay checks | `src/edl/validation.py`, `src/edl/detection.py`, `src/edl/mutations.py`, `tests/` | Complete |
| **Investigation** | 16 evidence-backed packages, including 3 flagships, with timelines, queries, evidence hashes, response, and lessons | `investigations/`, `schemas/investigation.schema.json` | Complete |
| **Quality and measurement** | Sufficient statistics, metric-specific Wilson intervals, prevalence projections, corpus taxonomy, recorded holdout/mutation/drift evidence, semantic counterfactuals, 30-day replay, backtest, evidence profiles, and debt | `schemas/metrics.schema.json`, `src/edl/quality.py`, `src/edl/corpus.py`, `src/edl/counterfactual.py`, `src/edl/replay.py`, `reports/` | Complete |
| **Resource economics and attribution** | Measured streaming resources across smoke and functional workloads and two execution strategies with a correctness prerequisite, macOS process identity, OAuth authority mapping, and deepened hunt evidence | `src/edl/economics.py`, `src/edl/oauth_authority.py`, `reports/resource-economics.md`, `reports/oauth-authority-lineage.md` | Complete |
| **Backend correlation conformance** | Native DuckDB SQL temporal join and OpenSearch query plus Python correlation runner compared on shared scenarios and semantic differential cases | `src/edl/correlation_conformance.py`, `reports/correlation-conformance.md` | Complete |
| **Operational assurance** | Seeded workload profiles, bounded event-time replay, checkpoint recovery, observability-aware health, genuine shadow comparison, versioned activation, and exact rollback | `src/edl/workload.py`, `src/edl/streaming.py`, `src/edl/health.py`, `src/edl/shadow_eval.py`, `src/edl/activation.py` | Complete |
| **Agent authority** | Canonical delegated-authority model, independent identity/tool/policy/resource/egress producers, lineage reconstruction, separate behavioral/authorization/operation/evidence assessment, and evaluation | `authority/`, `src/edl/authority.py`, `src/edl/authority_lab.py`, `src/edl/authority_eval.py`, `reports/agent-authority-*.md` | Complete |
| **Adversary emulation** | 10 campaigns with 10 executable instances, independent ground truth, strict and lenient rule-fixture support, and a three-state ATT&CK Navigator layer | `campaigns/`, `campaigns/instances/`, `src/edl/campaigns.py`, `src/edl/campaign_runtime.py`, `reports/campaign-execution.md` | Complete |
| **Threat hunting** | 8 hunts with 4 conversions, 2 telemetry gaps, 1 negative, and 1 inconclusive result | `hunts/`, `src/edl/hunts.py`, `reports/hunt-results.md` | Complete |
| **Multi-backend** | OpenSearch, DuckDB, and Kusto execution plus SPL and Elastic translation | `src/edl/backends.py`, `src/edl/translations.py`, `reports/backend-conformance.md` | Complete |
| **Lifecycle and ownership** | Draft, tested, shadow, lab-promoted, deprecated, retired; owners, backups, review dates, evidence-gated promotion, rollback, and retirement | `src/edl/lifecycle.py`, `src/edl/shadow.py`, `config/owners.yaml`, `reports/lifecycle.md` | Complete |
| **Response automation** | 3 simulated playbooks with signed synthetic approvals bound to incident, target, actions, role, and policy; verified resource state transitions; compensation and rollback semantics; replay ledger; atomic locked state; partial-failure and recovery tests | `playbooks/`, `src/edl/approvals.py`, `src/edl/approval_verifier.py`, `src/edl/response_state.py`, `src/edl/automation.py`, `docs/automation.md` | Complete |
| **Release engineering** | Manifest, verification, simulated deploy, rollback, changelog, and cost model | `release/manifest.json`, `src/edl/release.py`, `src/edl/cost.py` | Complete |
| **Threat modeling** | Assets, trust boundaries, adversary profiles, attack paths, ATT&CK mapping, and gaps for identity, cloud, Kubernetes, CI/CD, macOS, and AI agents | `docs/threat-model.md` | Complete |
| **Software engineering** | Typed Python, schema validation, unit and integration tests, deterministic outputs, and a coverage floor | `src/edl/`, `tests/`, `Makefile`, `pyproject.toml` | Complete |
| **Documentation** | Reviewer guide, evidence index, ADRs, non-goals, lifecycles, quality, backends, flagships, and generated reports | `README.md`, `docs/`, `reports/` | Complete |

## Evidence standards

- Every **Complete** artifact exists and can be inspected.
- Detections include recorded fixture, holdout, mutation, drift, and review evidence before
  lab promotion.
- Correlated findings are tenant-scoped and reviewed in `reports/correlation-audit.md`.
- Campaign findings are executed against independent instance ground truth.
- Investigations distinguish observed evidence from inference.
- Metrics include sample size, method, confidence interval, prevalence assumption, and
  limitations.
- Design documents record alternatives, non-goals, and trade-offs.

The matrix is updated as work lands. **Planned** means planned, not implemented.
