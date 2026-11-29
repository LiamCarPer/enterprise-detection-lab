# Quality, Replay, and Drift

A detection is tested against authoring fixtures, a sealed holdout corpus, mutation
cases, a 30-day replay, and drift injection. Each result is written to a report.

## Metrics v2

Every `metrics.json` includes:

- `sample_size`, `evaluation_unit`, precision, recall, and false-positive rate.
- `prevalence_assumption`, `alerts_per_10k_events`, `estimated_alerts_per_day`, and
  `cost_per_alert_usd`.
- Wilson confidence intervals for precision, recall, and false-positive rate.
- `holdout_size`, `mutation_cases`, `drift_status`, and `lifecycle_state`.
- Method and limitations, including the synthetic-data boundary.

`edl quality upgrade` adds the fields to existing files. `edl quality scorecards`,
`edl quality debt`, and `edl quality summary` render the review surface.

## Sealed holdout

Holdout corpora live under `lab/datasets/synthetic/holdout/` and are stored separately
from authoring fixtures. `edl shadow run` evaluates a detection against both. The
corpora are small and synthetic; they measure stability, not production accuracy.

## Mutations

The mutation suite covers field order, timestamp format, nulls, unicode, nested versus
flat fields, case changes, duplicates, and out-of-order events. A detection must still
produce the same pass decision under each mutation.

## Replay and backtest

`edl backtest run` builds a deterministic 30-day stream from source samples. The stream
includes duplicate and late markers and injects flagship positive fixtures. The report
includes total hits, alerts per day, top noisy rules, injected hits, and p50 and p95
query latency.

The replay is a behavior test, not a volume forecast.

## Shadow and promotion

`edl shadow run` executes fixtures, holdout, and mutations. Promotion requires all three
and the quality fields. `edl shadow promote` changes the lifecycle state and writes an
audit event. `edl shadow rollback` returns the artifact to tested.

## Drift classes

| Class | Injection | Observation |
|---|---|---|
| Schema | Remove a declared event-time field | Normalization rejects the event |
| Enum | Force an undeclared classifier value | Normalization rejects the class |
| Volume | Replay a burst | The burst is observable above baseline |
| Latency | Shift event time behind the newest event | Late event count increases |
| Duplicate or identity | Replay the same identity | Deterministic deduplication collapses it |

`edl drift run` writes `reports/drift-results.md`. `edl drift health` maps each source to
its dependent detections in `reports/telemetry-health.md`.

## Evidence

- `reports/detection-metrics.md`
- `reports/detection-scorecards.md`
- `reports/detection-debt.md`
- `reports/backtest.md`
- `reports/shadow-evidence.md`
- `reports/drift-results.md`
- `reports/telemetry-health.md`
