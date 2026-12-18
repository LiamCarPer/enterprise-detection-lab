# Enterprise Detection Lab

[![CI](https://github.com/LiamCarPer/enterprise-detection-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/LiamCarPer/enterprise-detection-lab/actions/workflows/ci.yml)

Detection content is often managed as disconnected rules, saved searches, and
screenshots. This repository treats detections as versioned software: each detection
owns its telemetry contract, tests against positive, negative, holdout, and benign
behavior, records quality metrics with confidence intervals, and links to an
investigation, campaign, and response playbook. The thesis is that the lifecycle, not
the rule count, is the unit of engineering quality.

**Status:** v1.3.0. The repository contains 25 telemetry sources, 55 active detections
plus 1 retired package, 26 correlated detections, 16 investigations, 10 adversary
campaigns, 8 hunts, 3 executable backends, 2 translated backends, 5 drift classes, and 3
approval-gated response playbooks.

[Reviewer guide](docs/reviewer-guide.md) · [Evidence index](docs/evidence-index.md) ·
[Repository status](reports/repository-status.md) · [Non-goals](docs/non-goals.md)

## Architecture

```mermaid
flowchart TB
    subgraph Sources
        I[Identity]
        E[Endpoint and macOS]
        C[Cloud]
        S[SaaS and CI/CD]
        N[Network]
        K[Kubernetes]
        A[AI agent runtime]
    end
    Sources --> Contracts[Telemetry contracts]
    Contracts --> Ingest[Normalize, classify, deduplicate]
    Ingest --> Store[(OpenSearch daily indices)]
    Store --> Detect[Detection replay and correlation]
    Detect --> Quality[Fixtures, holdout, mutations]
    Quality --> Replay[30-day replay and backtest]
    Replay --> Shadow[Shadow promotion]
    Shadow --> Promoted[Lab-promoted candidates]
    Promoted --> Response[Approval-gated playbooks]
    Detect --> Campaigns[Campaign instance execution]
    Campaigns --> Navigator[ATT&CK Navigator]
    Detect --> Backends[OpenSearch, DuckDB, Kusto]
    Detect --> Translations[SPL and Elastic translation]
```

The local stack is for development and testing only. OpenSearch security is disabled,
the Kusto emulator has no authentication, and all ports bind to `127.0.0.1`.

## At a glance

| Area | Count or state |
|---|---|
| Telemetry sources | 25, all with contracts, samples, and manifest hashes |
| Active detections | 55: 49 tested-only and 6 lab-promoted, plus 1 retired package |
| Correlated or multi-event detections | 26 |
| Lab-promoted candidates | 6 with recorded holdout, mutation, drift, owner, review date, and statistical evidence. No deployment is claimed. |
| Investigations | 16, including 3 flagship cases |
| Adversary campaigns | 10 campaigns with 10 executable instances. Instance execution currently validates 47 of 49 steps, with 0 missed steps and 2 unobservable steps. The 47 of 49 figure remains rule-fixture support, not campaign-instance recall. |
| Hunts | 8, including 4 conversions, 2 telemetry gaps, 1 negative, and 1 inconclusive |
| Executable backends | OpenSearch, DuckDB, Kusto |
| Translated backends | Splunk SPL, Elasticsearch Lucene |
| Drift classes | Schema, enum, volume, latency, duplicate or identity |
| Response playbooks | 3, signed approval gated, target bound, and simulated |
| Quality gate | `make check`, 90 percent statement-coverage floor, non-mutating verification |
| Campaign execution | 10 instances, 47 validated, 0 missed, 2 unobservable |
| Semantic counterfactuals | 6 suites covering principal, session, tenant, application, host, and risk conditions |
| Agent authority lab | 10 scenarios across authorized, denied, unauthorized, expired, conflicting, and incomplete evidence conditions |
| Streaming workload | Smoke 10,000 events; functional 100,000; benchmark 1,000,000; optional stress 10,000,000 |
| Detection health | Healthy, degraded, blind, and unknown states from required telemetry dependencies |
| Shadow comparison | Rejected, promoted, and inconclusive candidate examples |

Counts are regenerated in [`reports/repository-status.md`](reports/repository-status.md)
and [`release/manifest.json`](release/manifest.json).

## Flagships

### Identity to SaaS OAuth and token theft

Risky sign-in, OAuth consent, scope and application inventory checks, mailbox, file, and
Teams access, and external forwarding. Start with
[`detections/identity/`](detections/identity/),
[`investigations/05-oauth-consent-grant/`](investigations/05-oauth-consent-grant/), and
[`campaigns/cmp-004.yaml`](campaigns/cmp-004.yaml).

### macOS infostealer to SaaS session theft and cloud

Unsigned execution from a user-writable path, browser credential or session store
access, launch agent persistence, TCC abuse, SaaS session reuse, and cloud key creation.
Start with [`telemetry/sources/macos-endpoint.yaml`](telemetry/sources/macos-endpoint.yaml),
[`detections/endpoint/`](detections/endpoint/),
[`investigations/15-macos-infostealer-saas-cloud/`](investigations/15-macos-infostealer-saas-cloud/),
and [`campaigns/cmp-005.yaml`](campaigns/cmp-005.yaml).

### AI agent and MCP to non-human identity and data access

An approved agent consumes untrusted content, invokes an untrusted shell tool, reads a
secret outside its allowlist, and transfers high-sensitivity data to an external
destination. The detections observe runtime behavior only. They do not classify prompt
text. The authority lab reconstructs the delegation chain from independent identity, tool
gateway, policy, resource, and egress evidence. Start with
[`docs/agent-authority.md`](docs/agent-authority.md),
[`authority/scenarios/`](authority/scenarios/), and
[`telemetry/sources/ai-agent-runtime.yaml`](telemetry/sources/ai-agent-runtime.yaml),
[`config/agents.yaml`](config/agents.yaml), [`detections/agent/`](detections/agent/),
[`investigations/14-ai-agent-mcp-data-exfiltration/`](investigations/14-ai-agent-mcp-data-exfiltration/),
and [`campaigns/cmp-008.yaml`](campaigns/cmp-008.yaml).

## Quick start

Requirements: Python 3.12, [uv](https://docs.astral.sh/uv/), and Docker Compose.

```bash
git clone https://github.com/LiamCarPer/enterprise-detection-lab.git
cd enterprise-detection-lab
cp .env.example .env
make install
make check
```

Run the lab and ingest every domain:

```bash
make lab-up
make lab-bootstrap
make ingest-identity
make ingest-endpoint
make ingest-cloud
make ingest-saas
make ingest-network
make ingest-kubernetes
make ingest-agent
make test-detections
make test-lab
```

A clean clone can reproduce the core evidence with this sequence:

```bash
make install
make check
make lab-up
make lab-bootstrap
make ingest-identity && make ingest-endpoint && make ingest-cloud
make ingest-saas && make ingest-network && make ingest-kubernetes && make ingest-agent
make test-detections
make test-opensearch
edl campaign report
edl backend conformance
edl backtest run
edl drift run
edl cost report
edl release build
edl release verify
```

## Lifecycle

A detection moves through `draft`, `tested`, `shadow`, `production`, `deprecated`, and
`retired`. The metadata status `production` is reported as **lab-promoted**; no
deployment is claimed. Non-draft artifacts declare an owner, backup owner, and review
date from [`config/owners.yaml`](config/owners.yaml). Promotion requires recorded
fixture, holdout, mutation, drift, and review evidence. Expired exceptions fail
validation. One package completes the full lifecycle to retirement.

See [Lifecycle](docs/lifecycle.md) and [Quality](docs/quality.md).

## Quality model

Every metrics file stores sufficient statistics: true positives, false positives, true
negatives, and false negatives, plus the evaluation unit, corpus digest, detector
version, evaluator version, candidate query hits, completed findings, and confidence
intervals. Precision, recall, and false-positive rate are derived from their own
denominators. Zero-denominator metrics are reported as undefined.

The quality surface includes:

- author-visible synthetic evaluation corpora under `lab/datasets/synthetic/holdout/`.
  They are not independent, blinded, or sealed.
- recorded mutation cases, including skipped and not-applicable cases
- a deterministic 30-day replay with duplicates, late events, and injected fixtures
- a backtest with noisy-rule ranking and latency
- recorded promotion evidence and an audit trail
- five drift classes and a telemetry health report
- multidimensional evidence profiles and a debt register

See [Quality](docs/quality.md) and the reports in [`reports/`](reports/).

## Detection coverage

| Domain | Tested | Examples |
|---|---:|---|
| Identity | 14 | risky sign-in, OAuth consent, token anomalies, session replay, Okta MFA fatigue |
| Endpoint | 8 | encoded PowerShell, Office child process, LSASS access, service install, macOS infostealer behaviors |
| Cloud | 10 | CloudTrail, IAM, Lambda, S3, Azure role assignment, GCP service account key, GuardDuty |
| SaaS | 12 | inbox forwarding, GitHub owner and workflow changes, Exchange delivery, DLP, approvals |
| Network | 2 | long TXT DNS query, high-severity malware alert |
| Kubernetes | 3 | privileged pod, container shell, cluster-admin binding |
| AI agent | 6 | untrusted tool call, shell execution, secret access, MCP trust, identity change, external transfer |

The full list is in [`reports/detection-metrics.md`](reports/detection-metrics.md) and
[`reports/lifecycle.md`](reports/lifecycle.md).

## Investigations and campaigns

Sixteen investigations cover the modeled paths: three flagship cases and thirteen
supporting cases. Campaigns are deterministic YAML specifications with ordered steps,
expected detections, evidence, and gap reasons. Executable instances under
`campaigns/instances/` declare scenario events and independent ground truth. The
executor runs those events through the normal query and correlation path and compares
actual findings by campaign, entity, and evidence identity. The three-state ATT&CK
Navigator layer remains a mapping view in
[`reports/attack-navigator.json`](reports/attack-navigator.json).

See [Campaigns](docs/campaigns.md) and [Hunts](docs/hunts.md).

## Backends and translation

OpenSearch executes every tested detection. DuckDB and the Kusto emulator execute a
seven-detection event-level conformance slice. Every Sigma rule is translated to Splunk
SPL and Elasticsearch Lucene with pySigma. The capability matrix states which detections
are implemented on each backend and which differences are semantic rather than
incidental.

See [Backends](docs/backends.md) and
[`reports/backend-conformance.md`](reports/backend-conformance.md).

## Response and release

Three approval-gated playbooks cover identity compromise, OAuth application containment,
and cloud key containment. Approvals are standard HS256 JWTs using a committed synthetic
lab key and are bound to the incident, playbook, exact target, allowed action set,
approver identity and role, and policy version. Execution uses a locked bounded synthetic
resource registry with before and after state, verification, audit evidence, replay
protection, explicit compensation for irreversible actions, and recovery that can complete
only after verifying current state.

`edl release gate`, `evidence`, `build`, `verify`, `deploy`, and `rollback` produce a
source-bound evidence bundle, release manifest, and simulated deployment records. The
release verifier fails closed on missing artifacts, mismatched source or corpus digests,
missing gate records, or failed gates. Historical tags are not moved.

See [Automation](docs/automation.md) and [Release](docs/release.md).

## Repository layout

```text
src/edl/                 CLI, ingestion, validation, detection runner, quality, backends
telemetry/sources/       25 telemetry contracts
detections/              detection packages, rejected catalog, retired package
investigations/          16 evidence-backed investigations
campaigns/               10 campaigns and executable instances
counterfactuals/         6 semantic counterfactual suites
hunts/                   8 threat hunts with outcomes
playbooks/               3 approval-gated response playbooks
config/                  owners, tenant policy, cloud policy, AI agent inventory
schemas/                 JSON schemas for every artifact
lab/                     compose bootstrap, synthetic datasets, corpus taxonomy
docs/                    reviewer guide, ADRs, lifecycle, quality, backends, flagships
reports/                 generated metrics, coverage, backtest, drift, cost, release
tests/                   unit, integration, and OpenSearch-backed lab tests
release/                 release manifest
```

## Quality gates

- `make check` runs lint, format, type checks, strict validation, matrix freshness,
  metrics freshness, and the unit and integration suite with a coverage floor.
- `make test-opensearch` runs the OpenSearch-backed ingestion, detection, investigation,
  baseline, campaign, holdout, mutation, replay, and backend tests.
- `make test-lab` runs the full lab suite.
- `edl validate --strict` checks schema, required files, links, lifecycle metadata,
  owners, review dates, exceptions, campaigns, hunts, and playbooks.
- `edl translation check` validates parser shape for every translated rule.
- `edl drift run --check` and `edl drift health --check` validate drift evidence.
- `edl campaign report --check` and `edl hunt report --check` validate generated reports.
- `edl quality scorecards --check` and `edl quality debt --check` validate review surfaces.

## Documentation

| Document | Purpose |
|---|---|
| [Reviewer guide](docs/reviewer-guide.md) | Theme-based inspection paths |
| [Evidence index](docs/evidence-index.md) | Claim to artifact to test to report |
| [Lifecycle](docs/lifecycle.md) | States, ownership, promotion, retirement |
| [Quality](docs/quality.md) | Metrics, holdout, mutation, replay, drift |
| [Backends](docs/backends.md) | Executable and translated backends |
| [Campaigns](docs/campaigns.md) | Coverage math and Navigator states |
| [Hunts](docs/hunts.md) | Hunt outcomes and conversions |
| [Automation](docs/automation.md) | Approval-gated response |
| [Release](docs/release.md) | Manifest, deploy, rollback |
| [macOS flagship](docs/macos.md) | Enterprise macOS attack path |
| [AI agent authority](docs/agent-authority.md) | Delegated authority, lineage, and evidence-backed conclusions |
| [Operational assurance](docs/operational-assurance.md) | Streaming workload, event time, health, shadow, and rollback |
| [AI agent flagship](docs/ai-agent.md) | Non-human identity and tool abuse |
| [Threat model](docs/threat-model.md) | Assets, boundaries, paths, and gaps |
| [Non-goals](docs/non-goals.md) | What this does not prove |
| [Artifact model](docs/artifact-model.md) | Package contracts |
| [Detection testing](docs/detection-testing.md) | Fixture replay and metrics |
| [Ingestion](docs/ingestion.md) | Canonical events and deduplication |
| [CLI](docs/cli.md) | Commands and exit codes |
| [Telemetry matrix](docs/telemetry-matrix.md) | Generated source contract matrix |

## Limitations

- All data is synthetic. Fixtures and replay prove contract and behavior stability, not
  production accuracy.
- Holdout corpora are author-visible and derived from the same synthetic source shapes.
  They are not independent, blinded, or sealed.
- Samples are small. The lab does not model production scale, backpressure, retries,
  dead-letter queues, or multi-tenant isolation.
- Backend conformance is a representative event-level slice. The native correlation
  conformance suite compares OpenSearch query plus the Python runner against a native
  DuckDB SQL temporal join; see `reports/correlation-conformance.md`.
- Translation is validated for parser shape, not executed against live Splunk or Elastic.
- The AI flagship does not inspect prompt or completion text.
- The macOS flagship does not collect browser credential contents or live
  EndpointSecurity streams.
- Cost figures are planning estimates with explicit assumptions.
- Response playbooks are simulated. No production containment is performed. The approval
  key is a public synthetic test key, and all resource state is local and synthetic.
- Campaign-instance execution is synthetic and currently validates 47 of 49 declared
  steps. Missed and unobservable steps remain explicit rather than being counted as
  success.
- Correlation keys are tenant-scoped, but weak and moderate keys do not establish a
  common process or principal. See `reports/correlation-audit.md`.
- Six semantic counterfactual suites cover representative predicates. They are not a
  universal attack generator or a complete predicate-proof system.

See [Non-goals](docs/non-goals.md) for the full boundary.

## Design principles

1. **Contracts first.** Every detection declares the telemetry it needs, including
   timing, quality assumptions, and known gaps.
2. **Reproducible by default.** The same commit, sample data, and commands produce the
   same local result.
3. **Detection as code.** Rules, queries, tests, runbooks, and metrics are versioned and
   reviewed together.
4. **Test both sides.** Every detection is exercised against adversary behavior and a
   benign baseline.
5. **Measure quality.** Precision, recall, false positives, latency, prevalence, cost,
   and limitations are first-class outputs.
6. **Idempotent operations.** Replaying a dataset overwrites deterministic document IDs
   rather than creating duplicates.
7. **Document judgment.** Trade-offs, non-goals, and limitations are part of the
   artifact.
8. **Synthetic or public data only.** No production or customer data in the repository.

## Related standards and tools

- [SigmaHQ](https://github.com/SigmaHQ/sigma) and [pySigma](https://github.com/SigmaHQ/pySigma)
  for vendor-neutral detection rules and conversion.
- [OpenSearch](https://opensearch.org/) for the primary query backend.
- [DuckDB](https://duckdb.org/) for the embedded SQL backend.
- [MITRE ATT&CK](https://attack.mitre.org/) and [MITRE ATLAS](https://atlas.mitre.org/)
  for technique mapping.
- [OWASP Agentic Top 10](https://genai.owasp.org/) for agentic risk themes.
- [OpenTelemetry GenAI](https://opentelemetry.io/) and [OCSF](https://ocsf.io/) for
  telemetry shape.
- [Falco](https://falco.org/), [Zeek](https://zeek.org/), and
  [Suricata](https://suricata.io/) for runtime and network telemetry.

## Contributing

Open an issue for design discussion before large changes. Run `make check` before
opening a pull request. Lab tests require `make lab-up` and `make lab-bootstrap`.

## License

MIT. See [LICENSE](LICENSE).

## Maintainer

Liam Carvajal · [@LiamCarPer](https://github.com/LiamCarPer)
