# v1.0.1 Release Notes

## Scope

v1.0.1 is an evidence-integrity and correctness release for the existing v1.0.0
repository. It does not add detection IDs, campaign-instance execution, correlation
semantics changes, or the agent authority flagship.

## Corrected defects

- Metrics now store sufficient statistics: true positives, false positives, true
  negatives, and false negatives, with explicit populations and evaluation units.
- Precision, recall, and false-positive rate are derived from their own denominators.
- Wilson confidence intervals use the correct denominator and are undefined when the
  denominator is zero.
- Alert-volume projections include recall and false-positive rate and state their unit
  and assumptions.
- Detection inventory uses canonical lifecycle semantics. Metadata status `production`
  is reported as lab-promoted.
- Release evidence is source-bound and fail-closed. Missing artifacts, mismatched source
  or corpus digests, missing gate records, and failed gates fail verification.
- Check-only commands no longer write tracked reports.
- Quality profiles replace the weighted score and do not treat missing evidence as
  success.
- Holdout terminology no longer describes author-visible synthetic corpora as sealed or
  independent.
- Documentation counts and timestamps are derived from actual inventory and execution.

## Evidence

- `reports/detection-metrics.md` contains sufficient statistics and metric-specific
  intervals.
- `reports/detection-scorecards.md` reports multidimensional evidence profiles.
- `reports/detection-debt.md` reports missing or stale evidence.
- `reports/evidence/` contains recorded holdout, mutation, and drift evidence.
- `reports/gates/` contains actual gate execution records.
- `release/evidence/1.0.1/evidence.json` contains the detached evidence bundle.
- `release/manifest.json` contains the source-tree digest, evidence identity, and
  required artifact hashes.

## Validation

Validation is recorded by `make release-gates` and the detached evidence bundle. The
release decision is based on executed gates, not on this document.

## Limitations

- The evaluation corpus is author-visible, synthetic, and derived from the same source
  shapes. It is not independent or blinded.
- Metrics are fixture measurements, not production accuracy.
- Campaign coverage is rule-fixture support, not campaign-instance execution.
- Backend conformance is a representative event-level slice.
- Translation is validated for parser shape, not live Splunk or Elastic execution.
- The AI and macOS flagships retain their documented telemetry boundaries.
- Response playbooks remain simulated.

## Inspect first

1. `reports/repository-status.md`
2. `reports/detection-metrics.md`
3. `reports/detection-scorecards.md`
4. `reports/detection-debt.md`
5. `release/evidence/1.0.1/evidence.json`
6. `release/manifest.json`
