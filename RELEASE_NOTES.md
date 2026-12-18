# v1.3.0 Release Notes

## Scope

v1.3.0 deepens cross-backend correlation evidence, measured resource economics,
attribution, evidence-driven hunting, and simulated response safety. It preserves the
55-package detection ceiling and does not add or renumber detection IDs.

## What changed

### Native correlation conformance and semantic differentials

- `DET-IDN-009` now has independent cross-backend execution coverage.
- OpenSearch runs the native query plus the existing Python correlation runner.
- DuckDB evaluates the temporal join natively in SQL.
- Three positive scenarios and six differential cases produce equivalent results.
- Differential cases cover null, missing, cross-tenant, exact 3600-second boundary,
  3601-second boundary, and case-sensitive identity behavior.
- Execution boundaries and remaining semantic limits are documented in
  `reports/correlation-conformance.md`.

### Measured detection resource economics

- Added `src/edl/economics.py` and `edl cost measure`.
- The smoke and functional profiles are measured over three repetitions each for two
  execution strategies: checkpointed and no-checkpoint streaming.
- Measurements include actual wall time, CPU time, peak traced memory, checkpoint size,
  state groups, queue depth, input payload bytes, query count, batch completion latency,
  event throughput, variance, and resource consumption per event and finding.
- The report records hardware, OS, runtime and backend versions, cache conditions,
  workload configuration, and methodology limits.
- Correctness is a prerequisite for comparison; every repeated and strategy run must match
  the reference finding identity, evidence event, and revision set exactly, and comparisons
  are suppressed on mismatch.
- Monetary costs remain separately modeled in `reports/cost-model.md` and are not derived
  from the measurements.
- Results are local experimental measurements, not production scale claims.

### macOS process attribution

- The macOS endpoint normalizer now retains process `pid`, `guid`, `start_time`,
  `parent_guid`, `executable_digest`, and session identity when present.
- `DET-END-006` correlates on host, user, and stable `process.guid`.
- A regression test confirms that a different process GUID with the same host, user, and
  PID does not match, covering unrelated process and PID reuse cases.
- `INV-015` records the process-identity lesson.

### OAuth and token lineage integration

- Added `src/edl/oauth_authority.py` and `edl authority oauth`.
- Consent and mail-access evidence map into the common authority model while keeping the
  user principal, consent application, stable application ID, scopes, and observed
  mail-access application separate.
- Missing credential references and unobserved token issuance or exchange evidence remain
  explicit limitations.
- `INV-005` and `INV-010` record the application-identity lesson.

### Evidence-driven hunting

- Deepened `HUNT-001` (converted) and `HUNT-004` (negative) with a population definition,
  initial and intermediate queries, observed distributions, competing explanations, a
  final decision, and evidence references.
- Both hunts use the existing synthetic reference data and preserve their outcomes.
- No new hunt IDs were added.

### Authenticated and target-bound response approvals

- Added standard HS256 JWT approvals using PyJWT and a committed non-secret synthetic
  lab key in `lab/keys/`.
- Signed claims bind approval identifier, nonce, incident identity, playbook identity,
  exact target, allowed action set, approver identity, approver role, policy version,
  issuance time, and expiration time.
- `src/edl/approvals.py` issues approvals and `src/edl/approval_verifier.py` verifies them
  without issuing or broadening authorization.
- Modified tokens, unknown keys or key IDs, wrong targets, wrong action sets, expired
  approvals, unauthorized roles, wrong policy versions, and agent-originated approvals
  are rejected.
- Dry-run validates the approval and planned transitions without changing synthetic state
  or consuming the approval. State-changing execution consumes the approval in a local
  replay ledger and returns the existing run for an identical replay.
- Added `schemas/approval.schema.json` and documented the simulated trust model.

### Verifiable simulated response state machine

- Added `src/edl/response_state.py` and `schemas/response-state.schema.json`.
- The bounded local registry represents identities, sessions, OAuth grants, service
  identities, credential references, permissions, and destination policies.
- Every action validates prerequisites, observes before state, applies one allowed local
  transition, observes resulting state, verifies the transition, records attributable
  audit evidence, and exposes recovery semantics.
- Reversible actions, such as disabling an identity or blocking a destination, restore
  recorded state with verification. Irreversible actions, such as revoking sessions or
  rotating a secret, record explicit compensation markers instead of claiming trivial
  restoration.
- Missing targets and state conflicts fail closed. Verification failure marks a run as
  failed or partially applied and cannot report success.

### Response concurrency, partial failures, and recovery

- State updates, run records, and the replay ledger use an exclusive local lock and
  atomic temporary-file replacement; audit records are append-only and tied to actual
  transitions.
- Concurrent requests cannot duplicate a protected transition. Duplicate requests obey
  idempotency, expired approvals stop execution, and partial failures remain explicit.
- Interrupted runs remain `running` until recovery verifies current resource state.
  Unverified recovery cannot be marked completed.
- Repeated rollback is idempotent. Rollback conflicts and invalid rollback targets fail
  explicitly.
- Added `edl playbook seed`, `edl playbook recover`, and `edl playbook state`.

## Validation

- `make check`: 1010 tests passed, 78 deselected, 91.52 percent statement coverage.
- `make test-opensearch`: 76 tests passed.
- Clean-clone reproduction: performed on the committed release candidate after evidence generation.
- Remote CI: not run; this is a local release candidate.

## Known limitations

- Response approvals, synthetic keys, resource state, and actions are local simulation
  controls only. The committed key is public and provides no production authentication.
- Resource economics measurements cover local smoke and functional profiles only and are
  not production throughput or scale claims. Per-finding latency is not instrumented; the
  report records batch completion latency instead. Bytes scanned is represented by
  serialized input payload size because the in-memory engine has no external storage scan.
- Cross-backend correlation conformance covers one difficult detection, three positive
  scenarios, and six differential cases; it is not universal SQL equivalence.
- OAuth lineage does not observe token issuance, exchange, refresh, or credential
  material, and mail access identifies the application by display name.
- macOS attribution is validated on synthetic endpoint events only and does not claim
  live EndpointSecurity collection.
- Deepened hunts use small synthetic reference populations.
- Existing limitations for synthetic corpora, behavioral agent detections, and
  unobservable campaign steps remain.

## Inspect first

1. `reports/correlation-conformance.md`
2. `reports/resource-economics.md`
3. `reports/oauth-authority-lineage.md`
4. `docs/automation.md`
5. `reports/hunt-results.md`
6. `release/evidence/1.3.0/evidence.json`
