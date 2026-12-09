# v1.0.2 Release Notes

## Scope

v1.0.2 strengthens detection semantics and campaign validation. It keeps the
55-package detection ceiling and does not add detection IDs or the agent authority
flagship.

## What changed

### Campaign-instance execution

- Added executable campaign instances under `campaigns/instances/`.
- Each instance declares scenario events, expected findings, entity attribution,
  evidence identity, temporal expectations, and observability gaps.
- `edl campaign execute` runs scenario events through the normal query and correlation
  path and compares findings with independent ground truth.
- Added separate static mapping, rule-fixture support, and campaign-execution reports.
- Current result: 10 instances, 49 steps, 43 validated, 4 missed, and 2 unobservable.
- The historical 47 of 49 figure remains rule-fixture support. It is not
  campaign-instance recall.

### Correlation semantics and entity isolation

- Added tenant-scoped correlation grouping through `correlation.tenant_field`.
- Events without a tenant value use an explicit `lab-default` scope.
- Added a correlation audit for all 26 correlated detections.
- The audit classifies 1 strong, 21 moderate, and 4 weak attribution records.
- Weak and moderate keys are documented as insufficient to prove a common process or
  principal.
- Added regression coverage for cross-tenant and missing-key collisions.

### Semantic counterfactual validation

- Added a counterfactual schema and runner.
- Each suite changes one security-relevant condition and declares expected outcomes
  independently of detector output.
- Added six passing suites covering risk level, application identity, tenant scope,
  approved application, host identity, and agent session identity.
- Added `reports/counterfactual-results.md`.

### Investigation evidence and hypotheses

- Extended the investigation schema with explicit claim states: observed, supported
  inference, competing hypothesis, unresolved, contradicted, and unobservable.
- Added claims to all 16 investigations.
- Added evidence hash verification and claim-to-evidence reference validation.
- Confirmed impact cannot be claimed without evidence or from an unresolved state.

### Corpus and mutation integrity

- Added `lab/datasets/corpus.yaml` with corpus classes, versions, digests, provenance,
  and availability.
- Added corpus digest verification to strict validation.
- Independent and unseen corpora are recorded as not executed.
- Mutation evidence now records mutation class, executed status, applicability, and
  outcome.
- Input-format mutations remain separate from semantic counterfactuals.

### Release provenance

- Release version is now 1.0.2.
- Evidence digests include campaign instances, counterfactual suites, and the corpus
  manifest.
- Release verification remains fail-closed for missing artifacts, digest mismatches,
  missing gates, and failed gates.

## Validation

- `make check`: 974 unit and integration tests passed with 93.90 percent
  statement coverage.
- `make test-opensearch`: 74 tests passed.
- `edl validate --strict`: 0 errors and 0 warnings.
- Campaign execution: 43 validated, 4 missed, 2 unobservable.
- Counterfactuals: 6 of 6 suites passed.
- Clean-clone reproduction: performed on the committed release candidate after evidence generation.
- Remote CI: not run for this local candidate.

## Limitations

- Campaign instances are synthetic and currently miss 4 of 49 declared steps. Missed
  and unobservable steps remain visible.
- Correlation keys are tenant-scoped, but weak and moderate keys do not establish a
  common process, principal, or causal chain.
- The independent and unseen corpus classes are not executed because no such corpus
  exists.
- Semantic counterfactuals cover representative predicates, not every predicate.
- Metrics remain fixture measurements, not production accuracy.
- Backend conformance is a representative event-level slice.
- Translation is validated for parser shape, not live system execution.
- Response playbooks remain simulated.

## Inspect first

1. `reports/campaign-execution.md`
2. `reports/campaign-coverage.md`
3. `reports/correlation-audit.md`
4. `reports/counterfactual-results.md`
5. `lab/datasets/corpus.yaml`
6. `release/evidence/1.0.2/evidence.json`
7. `release/manifest.json`
