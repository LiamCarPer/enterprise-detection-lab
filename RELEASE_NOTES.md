# v1.0.0 Release Notes

## Scope

v1.0.0 is a reference implementation of the detection engineering lifecycle. It is not a
production SIEM, a complete ATT&CK catalog, or an autonomous response system.

## Shape

- 20 telemetry sources across identity, endpoint, macOS, cloud, SaaS, network,
  Kubernetes, and AI agent runtime.
- 55 tested detections and 1 retired package.
- 26 correlated or multi-event detections.
- 16 investigations, including 3 flagships.
- 10 adversary campaigns with 47 of 49 steps strictly covered.
- 8 hunts with 4 conversions, 2 telemetry gaps, 1 negative, and 1 inconclusive result.
- 3 executable backends and 2 translated backends.
- 5 drift classes.
- 3 approval-gated response playbooks.
- 6 production candidates with holdout, mutation, shadow, owner, review date, and
  quality metrics.

Generated counts are in `reports/repository-status.md`.

## Flagships

1. Identity to SaaS OAuth and token theft.
2. macOS infostealer to SaaS session theft and cloud.
3. AI agent and MCP to non-human identity and cloud data access.

Each flagship has detections, a campaign, an investigation, and evidence links in the
reviewer guide.

## Quality model

- Metrics v2 with prevalence assumptions, Wilson confidence intervals, alerts per 10k
  events, estimated alerts per day, cost per alert, and limitations.
- Sealed holdout corpora and eight mutation classes.
- Deterministic 30-day replay with duplicates, late events, and injected fixtures.
- Backtest with noisy-rule ranking, injected-hit overlap, and latency.
- Shadow promotion and rollback with an audit trail.
- Five drift classes and a telemetry health report.
- Per-detection scorecards and a detection debt register.

## Release and response

- Release manifest with artifact hashes, deploy steps, and rollback steps.
- Simulated deploy and rollback records.
- Three approval-gated playbooks with scoped tokens, audit, idempotency, verification,
  and rollback.
- No real containment action is performed.

## Validation

- `make check` passes.
- `make test-opensearch` passes.
- `make test-lab` passes.
- `make test-detections` passes for all packages.
- `make test-backends` passes on OpenSearch, DuckDB, and Kusto.
- Coverage is above the 90 percent gate.
- Documentation style and link checks pass.
- No secrets, production data, or customer data are present.

## Limitations

- All data is synthetic. The repository does not prove production accuracy.
- Holdout and replay samples are small.
- Backend conformance is a representative event-level slice.
- Translation is validated for parser shape, not executed against live Splunk or Elastic.
- The AI agent flagship does not inspect prompt or completion text.
- The macOS flagship does not collect browser credential contents or live
  EndpointSecurity streams.
- Cost figures are planning estimates.
- Response playbooks are simulated.

## Inspect first

1. `README.md`
2. `docs/reviewer-guide.md`
3. `docs/evidence-index.md`
4. `reports/repository-status.md`
5. `reports/detection-metrics.md`
6. `reports/backend-conformance.md`
7. `reports/campaign-coverage.md`
8. `reports/backtest.md`

## Deliberately rejected

See `docs/rejected-detections.md` for three rejected or deferred ideas, one retired
package, and the reasons.
