# Detection Testing

`edl detection test` executes a detection package against its fixtures using the local OpenSearch lab. It verifies the native query, the telemetry normalization path, and the package's expected positive, negative, and benign behavior.

## Commands

```bash
make lab-up
make lab-bootstrap

edl detection test --id DET-END-000
edl detection test
edl detection test --include-templates
edl detection test --json
edl detection test --write-metrics
```

By default, `edl detection test` runs every non-template detection. Use `--id` to run one package, including the reference template, or `--include-templates` to include templates in an all-detection run.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Every selected detection passed. |
| 1 | At least one detection failed. |
| 2 | The runner could not execute. |

## Execution flow

1. Load `meta.yaml`, the OpenSearch query, source contracts, and all three fixture files.
2. Require every fixture to be marked `synthetic: true`.
3. Normalize each raw fixture event through the same source normalizer used by ingestion.
4. Create a temporary index such as `edl-events-detect-det-idn-001-<random>`.
5. Bulk-index the normalized fixtures with unique test IDs.
6. Execute the committed query with enough `size` to return every fixture.
7. Compare returned IDs against the expected fixture kind.
8. Run the query several times to capture local latency.
9. Delete the temporary index.

The temporary index matches the `edl-events-*` template, so canonical field mappings apply.

## Pass criteria

- Every positive fixture must match.
- No negative fixture may match.
- No benign fixture may match.

A detection with a missed positive or any unexpected hit fails the command.

## Metrics

`--write-metrics` writes `metrics.json` only for passing detections.

| Field | Meaning |
|---|---|
| `sample_size` | Total cases evaluated in the stated unit. |
| `evaluation.unit` | Event, scenario, finding, or incident. Units are not interchangeable. |
| `sufficient_statistics` | TP, FP, TN, and FN integer counts. |
| `populations` | Actual positive, actual negative, and predicted positive. |
| `precision` | `TP / (TP + FP)`; undefined when predicted positives are zero. |
| `recall` | `TP / (TP + FN)`; undefined when actual positives are zero. |
| `false_positive_rate` | `FP / (FP + TN)`; undefined when actual negatives are zero. |
| `confidence_intervals` | Wilson intervals using each metric's own denominator. |
| `candidate_query_hits` | Native query hits before correlation evaluation. |
| `completed_findings` | Completed findings after correlation evaluation. |
| `latency_ms_p50` | Median local query latency. |
| `latency_ms_p95` | 95th percentile local query latency. |
| `method` | How the measurements were produced. |
| `limitations` | Sample, environment, and query-path caveats. |

These are **synthetic fixture measurements**, not production detection quality. The committed metrics include that limitation explicitly.

Generate the aggregate report with:

```bash
edl detection report
edl detection report --check
```

The output is [`reports/detection-metrics.md`](../reports/detection-metrics.md).

## Correlation detections

A detection may declare an ordered sequence in `meta.yaml`:

```yaml
correlation:
  window_seconds: 1800
  group_by:
    - user
  steps:
    - source: entra-signin
      event_class: sign_in
      filters:
        all:
          result: success
          risk_level:
            - medium
            - high
    - source: entra-audit
      event_class: audit
      filters:
        all:
          action: Add owner to service principal
          resource.type: ServicePrincipal
      match_fields:
        - user
```

Each step's `source` and `event_class` must be declared in `meta.telemetry` for
that source.

`window_seconds` applies to each consecutive pair of steps: step `N+1` must
occur at or after step `N` and no more than `window_seconds` later. The window
is not measured from the first event, so a four-step sequence can span up to
three windows.

Steps may declare `match_fields` to require the same field values across
successive steps. In `DET-SAA-005`, the delegation and mail-access steps both
declare `mailbox`, so the accessed mailbox must match the delegated mailbox. In
`DET-SAA-008`, the external delivery and the DLP alert both declare
`message_id`, so the alert must describe the delivered message. In
`DET-SAA-009`, the approval, delivery, and DLP steps all declare `message_id`,
so a three-step sequence can carry the message identity from the approval
record through transport and into the DLP alert. The approval and DLP steps
also declare `content_scope`, so a denial for one dataset does not match an
alert for a different dataset sent to the same recipient.

Steps may also declare `match_any_fields` to require a non-empty intersection
between list-valued fields across steps. `DET-SAA-007` uses this for
`delivery_recipients`, so a rule that forwards to several external addresses
matches a delivery to any one of them.

Steps may set `exclude: true` after the required steps. An exclusion event
suppresses a sequence when it occurs after the first required event and within
the window, and when its declared fields match values established by the
required steps. `DET-SAA-009` uses this for a later approved request with the
same mailbox, recipient, and content scope. Exclusion steps must follow the
required steps, and every field they declare must be established by an earlier
step.

Required steps may declare `window_seconds` to override the global window for
the transition into that step. An exclusion step may declare its own
`window_seconds`, measured from the first required event. `DET-SAA-009` uses a
seven-day exclusion window so a superseding approval can suppress a sequence
after the main 24-hour window has elapsed. An exclusion step may also declare
`valid_until_field`; that timestamp must be at or after the last required
event, so an expired approval does not suppress the sequence. Exclusion steps may
set `min_count` and `distinct_by` to require a quorum of distinct events, such as
two different approvers in the same approval group.

Steps may also declare optional `filters` to narrow the events that can satisfy
that step. Filters are evaluated after the native query and before grouping and
`match_fields`. They only remove candidate events; they never add events that
the query did not return, so the committed native query must still be broad
enough to return every candidate. Two keys are supported:

- `filters.all`: a non-empty mapping of field to value. Every condition must
  match.
- `filters.any_of`: a non-empty array of non-empty mappings. At least one
  mapping must match. When both keys are present, both must hold.

Field names are dotted paths such as `resource.type`; empty segments and
whitespace are rejected. Values have these meanings:

| Value | Matching |
|---|---|
| Scalar string, number, or boolean | Exact match with strict types. `true` does not match `1` or `"true"`. |
| Non-empty array of scalars | IN semantics: matches when the document field equals any listed value. For a list-valued document field, matches on a non-empty intersection. |
| `{exists: true}` or `{exists: false}` | Presence check. A missing or null field fails positive filters and matches `exists: false`. |

The runner executes the native query, then evaluates the returned events as
ordered scenarios. Fixtures can use a `scenario` field to group events into one
case. Correlation metrics are **scenario-level**: each scenario contributes one
TP/FN/FP/TN result, not one result per event. The metrics `evaluation_unit`
field and report column make that distinction explicit.

`DET-IDN-003`, `DET-SAA-003`, `DET-SAA-004`, `DET-SAA-005`, and `DET-SAA-006` are the reference correlation detections. They sequence identity sign-in with audit events, a Microsoft 365 mailbox rule, mailbox or group delegation, self-delegation followed by mail access, and the full takeover-to-forwarding chain.

## Baseline evaluation

Use `edl detection baseline` to measure a detection query against a benign
activity corpus:

```bash
edl detection baseline \
  --id DET-END-001 \
  --dataset lab/datasets/synthetic/benign-baseline/endpoint.json
```

The result reports the number of cases, matched cases, and the false-positive
rate. Event detections are measured per event; correlation detections are
measured per scenario. `--query` accepts an alternative query path relative to
the detection package, which makes before/after tuning reproducible.

The endpoint tuning result is documented in
[`reports/false-positive-tuning.md`](../reports/false-positive-tuning.md). The
identity, cloud, SaaS, network, Kubernetes, and correlation results are summarized in
[`reports/benign-baseline-results.md`](../reports/benign-baseline-results.md).

## Fixture sources

Fixtures use the repository envelope:

```json
{
  "event": { "...": "raw source event" },
  "source": "sysmon",
  "synthetic": true,
  "note": "optional"
}
```

The runner normalizes `event` with the matching telemetry source contract. Detection queries therefore use canonical fields such as `event_code`, `process.image`, `risk_level`, or `action`, not raw source names.

## Sigma boundary

The Sigma rule remains the vendor-neutral representation of the detection. The current runner executes the native OpenSearch query. Sigma conversion and cross-backend equivalence are not part of this test yet, and the metrics limitations state that explicitly.

## Reference artifact

[`detections/endpoint/_template`](../detections/endpoint/_template) is the executable reference package:

```bash
edl detection test --id DET-END-000
edl detection test --id DET-IDN-001
```

The template is a contract reference. `DET-IDN-001` is the first real detection with a 15-event corpus, runbook, and committed metrics.

## Holdout, mutation, and shadow

Lab-promoted candidates carry evidence beyond the authoring fixtures:

```bash
edl shadow run --id DET-END-005
edl shadow promote --id DET-END-005 --yes
```

The shadow run executes the authoring fixtures, an author-visible synthetic evaluation
corpus, and eight mutation classes. Promotion also requires recorded, non-stale
holdout, mutation, and drift evidence and an eligible evidence profile. See
[Quality](quality.md).

## Backend conformance

A representative event-level slice executes on OpenSearch, DuckDB, and the Kusto
emulator:

```bash
edl backend conformance
```

Every Sigma rule is translated to Splunk SPL and Elasticsearch Lucene:

```bash
edl translation build
edl translation check
```

See [Backends](backends.md).

## Replay and drift

```bash
edl backtest run
edl drift run
edl drift health
```

The backtest writes `reports/backtest.md`. Drift writes `reports/drift-results.md` and
`reports/telemetry-health.md`.
