# Operational Assurance and Detection Reliability

v1.2.0 adds a bounded operational-assurance layer. It does not model a production
streaming platform or claim production throughput.

## Workload generation

`src/edl/workload.py` generates a seeded, entity-aware workload with:

- ordinary benign activity
- legitimate administrative activity
- security-relevant scenarios
- multi-tenant users, hosts, agents, applications, and workload identities
- independent ground-truth labels outside the detector payload

Profiles are experimental targets:

| Profile | Target events |
|---|---:|
| smoke | 10,000 |
| functional | 100,000 |
| benchmark | 1,000,000 |
| stress | 10,000,000, subject to hardware |

`edl workload run --profile smoke` writes actual cardinality and entity counts to
`reports/workload-smoke.md`.

## Event-time streaming

`src/edl/streaming.py` provides a narrow replay layer with:

- event time, arrival time, and processing order
- watermark and allowed lateness
- duplicate identity
- bounded queue and correlation state
- checkpoint and recovery
- event accounting for accepted, processed, rejected, duplicated, and late events
- finding revision by stable tenant, entity, and scenario key
- explicit backpressure instead of silent security-event drops

Delivery is at-least-once with idempotent processing. The implementation does not claim
exactly-once semantics.

`edl stream run --profile smoke` writes the accounting report to
`reports/streaming-smoke.md`.

## Measured resource economics

`edl cost measure` runs the bounded streaming engine repeatedly over smoke and functional
workloads and compares checkpointed and no-checkpoint execution strategies. It records
hardware, OS, runtime and backend versions, cache conditions, workload configuration,
repetition count and variance, wall time, CPU time, peak traced memory, checkpoint size,
state groups, queue depth, query count, input payload bytes, event throughput, batch
completion latency, and resource consumption per event and finding, then writes
`reports/resource-economics.md`. Correctness is a prerequisite: every repeated and strategy
run must match the reference finding identity, evidence event, and revision set exactly,
and comparisons are suppressed when correctness fails. Monetary costs remain in the
separate hypothetical cost model.

## Observability-aware detection health

`src/edl/health.py` evaluates the telemetry required by each active detection. States are:

| State | Meaning |
|---|---|
| healthy | Required sources, classes, fields, freshness, and recovery checks pass |
| degraded | The detection can run but assurance is reduced |
| blind | Critical observability is missing |
| unknown | No health evidence exists |

A healthy process is not a healthy detection. Missing health evidence never defaults to
healthy. Blind detections cannot produce successful negative findings. Retired packages
are excluded.

`edl health report` writes `reports/detection-health.md`.

## Genuine shadow comparison

`src/edl/shadow_eval.py` compares immutable incumbent and candidate versions on a common
ground truth. It reports true positives, false positives, misses, new findings, removed
findings, evidence completeness, attribution, latency, resources, and telemetry
completeness.

Decisions are `promote`, `reject`, or `inconclusive`. Incomplete telemetry is
inconclusive and cannot authorize promotion. The current corpus includes one rejected,
one promoted, and one inconclusive example.

`edl shadow compare` writes `reports/shadow-comparison.md`.

## Versioned activation and exact rollback

`src/edl/activation.py` stores the active and previous package identity by version and
digest. Activation requires current evidence and an immutable digest. Repeated activation
of the same digest is idempotent. Rollback restores the exact previous digest and can be
verified. Invalid rollback targets are rejected.

`edl activation show` writes `reports/activation-state.md`.

## Simulated response safety

`src/edl/approvals.py` and `src/edl/approval_verifier.py` provide standard HS256 JWT
approvals with a committed synthetic test key, separate issuer and executor roles, exact
target and action binding, expiry, and an explicit replay ledger. `src/edl/response_state.py`
stores a bounded synthetic resource registry and verifies before and after state for every
simulated transition. Reversible actions can roll back with verification; irreversible
actions record explicit compensation requirements. Local state updates use an exclusive lock
and atomic replacement, and interrupted runs can be recovered only by verifying actual
resource state. See [Automation](automation.md).

## Limits

- Workloads are synthetic and use local Python generation.
- The streaming layer is a bounded replay engine, not a distributed platform.
- Throughput figures are experimental local measurements, not production claims.
- Health evaluation uses source-contract status and injected observations.
- Shadow comparison uses a small fixed corpus.
- Activation is simulated and does not change a production detection engine.
- Response approvals, keys, actions, and resource state are local simulation controls only.
