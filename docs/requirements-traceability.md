# Engineering Requirements Traceability

This document maps engineering requirements for a detection platform to artifacts in this repository. It is a coverage index: pick a requirement, follow the artifact, inspect the evidence.

It is a directional engineering synthesis, not a formal standard or compliance certification. Requirements vary by organization, telemetry stack, and threat model.

## Matrix

| Requirement | Evidence standard | Repository artifact | Current evidence | Status |
|---|---|---|---|---|
| **Telemetry contracts** | Source fields, event time, ingest time, deduplication, required fields, latency, retention, cost, and known gaps | `telemetry/sources/`, `docs/telemetry-matrix.md` | 14 source contracts, generated matrix, hash checks | Complete |
| **Normalization and schema drift** | Canonical event shape, UTC enforcement, versioned mappings, tenant configuration, tests for source variation | `src/edl/ingest.py`, `src/edl/tenant.py`, `config/tenant.yaml`, `lab/bootstrap/opensearch/events-template.json`, tests | Identity, endpoint, cloud, SaaS, network, and Kubernetes normalizers, accepted-domain, approved-application, and cloud code-source policy validation, publisher-reputation enrichment, per-event classification, index mappings | In progress |
| **Detection-as-code** | Rules are versioned, reviewed, tested, converted, deployed, and retired like software | `detections/`, `docs/artifact-model.md`, `.github/workflows/` | Package contract, schema, fixtures, reference template, and CI quality/OpenSearch jobs | In progress |
| **Detection validation and regression** | Replay, attack simulation, negative tests, regression tests, and backend query checks | `src/edl/validation.py`, `src/edl/detection.py`, `detections/*/tests/`, `conformance/` | Thirty-seven detections pass OpenSearch fixture replay; investigation queries and linked detections pass in CI | In progress |
| **Benign baseline and false-positive control** | Measures noise against realistic benign activity, not an idle lab | `lab/datasets/synthetic/benign-baseline/`, `detections/*/fixtures/benign.json`, `reports/` | Twenty-nine benign corpora including SaaS, network, Kubernetes, sixteen scenario baselines, endpoint and SaaS tuning studies, and documented approved exceptions; broader workloads planned | In progress |
| **Detection quality metrics** | Precision, recall, false-positive rate, latency, sample size, method, and limitations | `schemas/metrics.schema.json`, `detections/*/metrics.json`, `reports/` | Per-detection fixture metrics and aggregate report for thirty-seven detections; production measurements planned | In progress |
| **Enterprise telemetry breadth** | Identity, endpoint, cloud, SaaS, network, and Kubernetes sources | `telemetry/sources/`, `docs/telemetry-matrix.md`, `lab/` | 14 contracts across six domains; 14 ingested | In progress |
| **Identity, cloud, SaaS, network, and Kubernetes depth** | Entra/AD/Okta, AWS/Azure/GCP audit, IAM, token and session abuse, SaaS audit, DNS and IDS alerts, Kubernetes audit and runtime alerts | `detections/identity/`, `detections/cloud/`, `detections/saas/`, `detections/network/`, `detections/kubernetes/`, `investigations/` | All telemetry domains ingested; thirty-seven detections and ten investigations tested, including approved-application, publisher-reputation, sensitive-scope, post-consent application-access, unused-grant, external role-trust, Lambda external-role, broad IAM policy, S3 public-access, Lambda code-provenance, LSASS credential-access, suspicious-service, and Kubernetes RBAC checks; broader coverage planned | In progress |
| **Threat modeling and ATT&CK mapping** | Attacker TTPs, attack paths, evasion, and telemetry implications | `docs/threat-model.md`, detection metadata, `investigations/` | Asset and trust-boundary model, adversary profiles, attack paths, ATT&CK coverage, and prioritized gaps | Complete |
| **Incident investigation** | Timeline, evidence, scope, containment, recovery, and lessons learned | `investigations/`, runbooks | Ten tested investigations with hashed evidence, timelines, response, and linked detection checks | Complete |
| **Automation and response safety** | Enrichment, triage, evidence capture, containment proposals, approval gates, and effect verification | `automation/` | Not implemented | Planned |
| **Software engineering quality** | Typed Python, focused modules, error handling, tests, deterministic outputs, coverage gate | `src/edl/`, `tests/`, `Makefile`, `pyproject.toml` | Typed package, unit/integration/lab tests, 90% coverage gate | Complete |
| **Backend portability** | Sigma plus native queries, backend-specific translation, and query validation | `detections/*/queries/`, `schemas/detection.schema.json` | OpenSearch query contract; Sigma rule present in template; KQL/Spl planned | In progress |
| **Data safety and provenance** | Synthetic or licensed data, hashes, provenance, no production data, no secrets | `lab/datasets/manifest.yaml`, `telemetry/sources/`, validation | SHA-256 checks, manifest, synthetic samples, data rules | Complete |
| **Operational documentation** | Architecture, setup, CLI, ingestion, limitations, and troubleshooting | `README.md`, `docs/`, `lab/README.md` | Architecture, ingestion, artifact, CLI, and lab docs | Complete |

## Coverage summary

| Metric | Current |
|---|---|
| Requirements mapped | 15 / 15 |
| Telemetry source contracts | 14 (14 ingested) |
| Identity, endpoint, cloud, SaaS, network, and Kubernetes ingestion | Complete |
| Detection packages implemented | 37 tested detections; 0 production detections |
| Detection testing | Fixture replay, pass/fail evaluation, metrics generation, and baseline tuning complete |
| Investigations implemented | 10 tested investigations; 0 published |
| CI and aggregate reporting | Complete |
| Automation | Planned |

The mapping is complete. The implementation is not. All fourteen contracted telemetry sources are ingested; thirty-seven detections and ten investigations pass in CI, and aggregate fixture metrics are committed. Broader benign coverage is next.

## How to use this document

1. Choose the requirement relevant to the change.
2. Follow the artifact column to the implementation.
3. Inspect the evidence and status.
4. Treat **Planned** as not implemented, regardless of how the capability is described elsewhere.
5. Update the row when the evidence changes.

## Scope and maintenance

This document is a directional engineering index, not a compliance certification. It does not replace organization-specific requirements or threat models. It is updated as artifacts are implemented, tested, and reviewed.
