# Quality, Replay, and Drift

A detection is tested against authoring fixtures, an author-visible synthetic evaluation
corpus, mutation cases, a 30-day replay, and drift injection. The evaluation corpus is
not independent, blinded, or sealed. Each result is written to a report or recorded
evidence artifact.

## Metrics v2

Every `metrics.json` includes:

- `sample_size`, `evaluation_unit`, true positives, false positives, true negatives,
  false negatives, and the resulting populations.
- Candidate query hits and completed findings, stored separately.
- Corpus identity, detector version, and evaluator version.
- Precision, recall, and false-positive rate derived from their own denominators.
- Wilson confidence intervals using those denominators, or undefined for zero
  denominators.
- Prevalence assumptions, projected alert volume, and prevalence-adjusted precision.
- Recorded holdout, mutation, and drift evidence status.
- Method and limitations, including the synthetic-data boundary.

`edl quality upgrade` adds the fields to existing files. `edl quality scorecards`,
`edl quality debt`, and `edl quality summary` render the review surface.

## Author-visible synthetic evaluation corpus

Evaluation corpora live under `lab/datasets/synthetic/holdout/` and are stored separately
from authoring fixtures. They are public, author-visible, and derived from the same
synthetic source shapes. They are not independent, blinded, or sealed. They measure
contract stability, not production accuracy.

## Mutations

The mutation suite covers field order, timestamp format, nulls, unicode, nested versus
flat fields, case changes, duplicates, and out-of-order events. `edl quality evidence`
records executed, skipped, and not-applicable cases. A skipped mutation is not a passed
mutation.

## Replay and backtest

`edl backtest run` builds a deterministic 30-day stream from source samples. The stream
includes duplicate and late markers and injects flagship positive fixtures. The report
includes total hits, alerts per day, top noisy rules, injected hits, and p50 and p95
query latency.

The replay is a behavior test, not a volume forecast.

## Evidence profiles and promotion

`edl quality scorecards` reports multidimensional evidence: fixture result, holdout,
mutation, drift, review, and promotion eligibility. No weighted score is used.

`edl shadow promote` requires an eligible evidence profile, recorded fixture, holdout,
mutation, and drift evidence, and a current review. Missing, failed, or stale evidence
blocks promotion. `edl shadow rollback` returns the artifact to tested.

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
- `reports/evidence/<detection>/holdout.json`
- `reports/evidence/<detection>/mutation.json`
- `reports/evidence/<detection>/drift.json`
- `reports/shadow-evidence.md`
- `reports/drift-results.md`
- `reports/telemetry-health.md`
