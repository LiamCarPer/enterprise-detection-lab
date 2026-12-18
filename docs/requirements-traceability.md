# Engineering Requirements Traceability

This document maps engineering requirements to artifacts in the repository. It is a
coverage index: pick a requirement, follow the artifact, inspect the evidence.

It is a directional engineering synthesis, not a formal standard or compliance
certification.

## Matrix

| Requirement | Evidence standard | Repository artifact | Current evidence | Status |
|---|---|---|---|---|
| **Telemetry contracts** | Source fields, event time, ingest time, deduplication, required fields, latency, retention, cost, and known gaps | `telemetry/sources/`, `docs/telemetry-matrix.md` | 25 source contracts, generated matrix, hash checks | Complete |
| **Normalization and schema drift** | Canonical event shape, UTC enforcement, versioned mappings, tenant configuration, drift tests | `src/edl/ingest.py`, `src/edl/drift.py`, `config/`, `lab/bootstrap/opensearch/events-template.json` | 25 normalizers, policy validation, per-event classification, index mappings, five drift classes | Complete |
| **Detection as code** | Rules are versioned, reviewed, tested, converted, promoted, and retired like software | `detections/`, `docs/artifact-model.md`, `.github/workflows/` | Package contract, schema, fixtures, 55 active detections (49 tested-only, 6 lab-promoted), 1 retired package, lifecycle metadata | Complete |
| **Detection validation and regression** | Replay, negative tests, holdout, mutation, semantic counterfactuals, backend checks, and regression tests | `src/edl/validation.py`, `src/edl/detection.py`, `src/edl/mutations.py`, `src/edl/counterfactual.py`, `tests/` | 55 active detections pass OpenSearch replay; 6 counterfactual suites pass; event-level slice passes DuckDB and Kusto conformance | Complete |
| **Benign baseline and false-positive control** | Measures noise against realistic benign activity | `lab/datasets/synthetic/benign-baseline/`, `detections/*/fixtures/benign.json`, `reports/` | 29 benign corpora, endpoint and SaaS tuning studies, and documented exceptions | Complete |
| **Detection quality metrics** | Precision, recall, false-positive rate, latency, sample size, method, confidence interval, prevalence, and limitations | `schemas/metrics.schema.json`, `detections/*/metrics.json`, `reports/` | Metrics v2 for all 55 active detections; 6 lab-promoted candidates with recorded holdout, mutation, and drift evidence | Complete |
| **Enterprise telemetry breadth** | Identity, endpoint, cloud, SaaS, network, Kubernetes, and AI agent sources | `telemetry/sources/`, `docs/telemetry-matrix.md`, `lab/` | 25 contracts across seven domains; 25 ingested, including five independent agent authority producers | Complete |
| **Identity, cloud, SaaS, network, Kubernetes, macOS, and AI depth** | Entra, Okta, AWS, Azure, GCP, GuardDuty, SaaS audit, DNS and IDS, Kubernetes audit and runtime, macOS endpoint, AI agent runtime | `detections/`, `investigations/`, `config/agents.yaml` | 55 active detections and 16 investigations, including the three flagships | Complete |
| **Threat modeling and ATT&CK mapping** | Attacker TTPs, attack paths, evasion, and telemetry implications | `docs/threat-model.md`, `campaigns/`, `campaigns/instances/`, `reports/attack-navigator.json` | Asset and trust-boundary model, adversary profiles, 10 campaigns, 10 executable instances, three-state layer | Complete |
| **Incident investigation** | Timeline, evidence, scope, containment, recovery, lessons, and explicit claim states | `investigations/`, runbooks | 16 investigations with hashed evidence, timelines, response, linked detections, and claim uncertainty states | Complete |
| **Automation and response safety** | Enrichment, triage, evidence capture, containment proposals, authenticated target-bound approval gates, effect verification, and recoverable failure states | `playbooks/`, `src/edl/approvals.py`, `src/edl/approval_verifier.py`, `src/edl/response_state.py`, `src/edl/automation.py`, `docs/automation.md` | 3 playbooks with signed HS256 synthetic approvals, exact target and action binding, dry-run separation, verified synthetic transitions, compensation and rollback semantics, replay ledger, locked atomic state, and concurrency, partial-failure, and recovery tests | Complete |
| **Backend portability** | Sigma plus native queries, backend-specific translation, and query validation | `detections/*/queries/`, `src/edl/backends.py`, `src/edl/translations.py` | OpenSearch for all, DuckDB and Kusto for 7, SPL and Elastic for all | Complete |
| **Resource economics and attribution depth** | Measured resource consumption, separate monetary model, macOS process identity, OAuth authority mapping, and deepened hunts | `src/edl/economics.py`, `src/edl/oauth_authority.py`, `src/edl/ingest.py`, `hunts/` | smoke and functional benchmarks over three repetitions and two execution strategies with correctness prerequisite, process.guid correlation, OAuth lineage mapping, two deepened hunts | Complete |
| **Native correlation conformance** | Independent OpenSearch/Python-runner and DuckDB SQL correlation semantics, shared corpus, differential cases | `src/edl/correlation_conformance.py`, `reports/correlation-conformance.md` | Same 3 scenarios, 6 differential cases pass | Complete |
| **Release and lifecycle** | Promotion, rollback, ownership, review, retirement, and release manifest | `src/edl/shadow.py`, `src/edl/release.py`, `release/manifest.json`, `config/owners.yaml` | 6 lab-promoted candidates, 1 retired package, corpus-bound evidence bundle, manifest, deploy and rollback records | Complete |
| **Agent authority and lineage** | Tenant-scoped principals, delegated grants, policy decisions, resource operations, egress, and evidence quality | `authority/scenarios/`, `src/edl/authority.py`, `src/edl/authority_lab.py`, `src/edl/authority_eval.py`, `telemetry/sources/agent-*.yaml` | 10 scenarios, 10/10 classification, 0 false confirmations, 0 cross-tenant false joins | Complete |
| **Operational assurance** | Seeded workload, event-time streaming, checkpoints, health states, shadow comparison, and exact rollback | `src/edl/workload.py`, `src/edl/streaming.py`, `src/edl/health.py`, `src/edl/shadow_eval.py`, `src/edl/activation.py` | 10k smoke workload, 10k replay, health states, reject/promote/inconclusive shadow, exact rollback | Complete |
| **Campaign and correlation correctness** | Executable scenarios, independent ground truth, tenant isolation, and attribution limits | `campaigns/instances/`, `src/edl/campaign_runtime.py`, `src/edl/correlation.py`, `reports/campaign-execution.md`, `reports/correlation-audit.md` | 47 of 49 steps validated, 0 missed, 2 unobservable; 26 correlations audited | Complete |
| **Data safety and provenance** | Synthetic or licensed data, hashes, provenance, no production data, no secrets | `lab/datasets/manifest.yaml`, `telemetry/sources/`, validation | SHA-256 checks, manifest, synthetic samples, data rules | Complete |
| **Operational documentation** | Architecture, setup, CLI, ingestion, quality, backends, flagships, limitations | `README.md`, `docs/`, `lab/README.md` | Reviewer guide, evidence index, ADRs, non-goals, generated reports | Complete |

## Coverage summary

| Metric | Current |
|---|---|
| Requirements mapped | 20 / 20 |
| Telemetry source contracts | 25 |
| Detection packages implemented | 55 active (49 tested-only, 6 lab-promoted), 1 retired |
| Correlated or multi-event detections | 26 |
| Lab-promoted candidates | 6 |
| Investigations | 16 |
| Campaigns | 10 |
| Campaign instances | 10 |
| Campaign-instance validated steps | 47 of 49 |
| Correlation audit records | 26 |
| Counterfactual suites | 6 |
| Corpus entries | 7 |
| Agent authority scenarios | 10 |
| Hunts | 8 |
| Executable backends | 3 |
| Translated backends | 2 |
| Drift classes | 5 |
| Response playbooks | 3 |
| CI and aggregate reporting | Complete |

## How to use this document

1. Choose the requirement relevant to the change.
2. Follow the artifact column to the implementation.
3. Inspect the evidence and status.
4. Treat **Planned** as not implemented, regardless of how the capability is described
   elsewhere.
5. Update the row when the evidence changes.

## Scope and maintenance

This document is a directional engineering index, not a compliance certification. It is
updated as artifacts are implemented, tested, and reviewed.
