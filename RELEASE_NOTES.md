# v1.2.0 Release Notes

## Scope

v1.2.0 adds operational assurance and detection reliability. It preserves the 55-package
detection ceiling and does not claim production scale, exactly-once delivery, or
production enforcement.

## What changed

### Streaming workload generation

- Added seeded, entity-aware workload generation with ordinary, administrative, and
  security-relevant activity.
- Added smoke, functional, benchmark, and optional stress targets.
- Entity cardinality and scenario counts are reported.
- Ground-truth labels remain outside detector payloads.

### Event-time semantics and recovery

- Added bounded event-time replay with watermarks and allowed lateness.
- Added duplicate handling, checkpoint and recovery, bounded correlation state, explicit
  backpressure, and event accounting.
- Delivery is at-least-once with idempotent finding revisions.
- Late and invalid events are counted rather than silently discarded.

### Observability-aware health

- Added healthy, degraded, blind, and unknown assurance states.
- Health reflects required sources, classes, fields, schema compatibility, freshness,
  duplicate rate, identity enrichment, authorization context, and recovery verification.
- Missing health evidence does not default to healthy.
- Retired detections are excluded.

### Genuine shadow comparison

- Added immutable incumbent and candidate comparison on common ground truth.
- Added reject, promote, and inconclusive decisions.
- Incomplete telemetry cannot authorize promotion.
- Candidate differences include new and removed findings, evidence completeness,
  attribution, latency, and resource use.

### Versioned activation and rollback

- Added activation records with version, immutable digest, evidence, approver, and time.
- Repeated activation of the same digest is idempotent.
- Rollback restores the exact previous digest and can be verified.
- Invalid rollback targets are rejected.

## Validation

- `edl workload run --profile smoke`: 10,000 events generated.
- `edl workload run --profile functional`: 100,000 events generated across 3 tenants, 150 users, 60 hosts, 30 agents, and 60 applications.
- `edl stream run --profile smoke`: 9,902 processed, 98 late, 282 findings.
- `edl stream run --profile functional`: 99,049 processed, 951 late, 1,454 deduplicated findings, maximum queue depth 376.
- `edl health report`: 55 healthy under default contract observations.
- `edl shadow compare`: one rejected, one promoted, and one inconclusive candidate.
- `make check`: 990 tests passed, 77 deselected, 92.57 percent statement coverage.
- `make test-opensearch`: 75 tests passed.
- Clean-clone reproduction: PENDING.
- Remote CI: PENDING.

## Known limitations

- Workloads are synthetic and generated locally.
- The streaming layer is a bounded replay engine, not a distributed platform.
- Throughput figures are experimental local measurements.
- Shadow comparison uses a small fixed corpus.
- Activation is simulated and does not change a production detection engine.
- CMP-010 campaign misses from earlier releases remain.
- No independently authored or unseen corpus exists.

## Inspect first

1. `docs/operational-assurance.md`
2. `reports/workload-smoke.md`
3. `reports/streaming-smoke.md`
4. `reports/detection-health.md`
5. `reports/shadow-comparison.md`
6. `reports/activation-state.md`
7. `release/evidence/1.2.0/evidence.json`
