# ADR 0003: Cap the tested detection corpus at 55

## Status

Accepted.

## Context

A larger catalog is easy to produce and hard to maintain. The repository is a reference
implementation of the lifecycle, not a rule count competition.

## Decision

Cap tested detections at 55. Supporting detections may be dropped when a flagship,
quality, or lifecycle need conflicts with the cap. A retired detection remains in the
repository as an artifact but is not counted as tested.

## Consequences

- Every new detection competes for a fixed slot.
- Low-quality detections are left out and documented in the rejected catalog.
- Coverage is measured by evidence and lifecycle state, not by count alone.
