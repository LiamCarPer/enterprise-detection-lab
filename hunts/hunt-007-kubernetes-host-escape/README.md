# Kubernetes Host Escape

## Hypothesis

A privileged pod that spawns a shell can reach the host filesystem.

## Method

Query the listed synthetic sources, review the evidence, and record the outcome.

## Findings

- Audit and Falco events show privilege and shell activity, but the lab has no host kernel or filesystem telemetry.
- The missing host telemetry is tracked as a gap.

## Outcome

telemetry-gap
