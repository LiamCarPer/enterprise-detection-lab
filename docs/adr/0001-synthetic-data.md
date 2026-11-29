# ADR 0001: Synthetic and public data only

## Status

Accepted.

## Context

The repository exercises detection logic, normalization, and response simulation. Real
telemetry introduces privacy, licensing, and safety risk, and it cannot be redistributed
with the project.

## Decision

Use synthetic or public, licensed data only. Every source contract declares a sample
path, provenance, license, and SHA-256. The manifest records the same hash. The
repository rejects production, customer, employer, and confidential data.

## Consequences

- The lab is reproducible without a tenant, cloud account, or endpoint fleet.
- Samples are small and cannot prove production precision, recall, or latency.
- Source shape fidelity is modeled, not guaranteed.
- Detections are tested against contracts and behavior, not live adversary traffic.
