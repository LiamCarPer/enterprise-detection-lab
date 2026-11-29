# Non-Goals and Limits

The repository is a reference implementation of the detection engineering lifecycle. It
is not a production platform, a complete threat model, or a claim of adversary coverage.

## What this does not prove

- Production precision, recall, latency, or cost. Fixtures and replay are synthetic.
- Complete ATT&CK coverage. The Navigator layer records modeled techniques, not every
  procedure for a technique.
- That a detection will fire on a live tenant, fleet, or cloud account.
- That a synthetic campaign matches a real adversary's timing, tooling, or scale.
- That Sigma translation is behaviorally equivalent on every backend. Translation is
  validated for parser shape and a representative event-level slice is executed.
- That prompt injection can be detected inside a model. The AI flagship observes tool,
  identity, secret, and data events only.
- That containment is safe or autonomous. Playbooks are approval-gated simulations.

## Out of scope

- Real malware, exploit code, live red-team activity, or live cloud accounts.
- Production deployment, on-call operations, and multi-tenant isolation.
- Commercial EDR or SIEM content.
- Human resources, legal, or disciplinary process.
- Full packet capture, memory forensics, or reverse engineering.
- Autonomous destructive response.

## Known limitations

- Samples are small. A handful of events per source demonstrates contract behavior.
- The lab does not model backpressure, retries, dead-letter queues, or cross-region
  replication.
- Holdout corpora are derived from the same synthetic source shapes, not independent
  production traffic.
- Cost figures are planning estimates with explicit assumptions.
- Backend coverage is partial and documented in the capability matrix.
- Drift injection covers one representative example per class.
