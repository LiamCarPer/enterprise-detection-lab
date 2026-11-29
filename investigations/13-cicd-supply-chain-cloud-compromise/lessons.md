# Lessons

- Source control and cloud evidence are linked by timing and actor, not a single session identifier.
- The lab does not execute a workflow.
- Owner and workflow changes need branch protection and review evidence.

## Detection gaps

- No CI runner logs.
- No artifact or container image provenance.
- No cloud role assumption chain.

## Telemetry gaps

- No GitHub Actions job logs.
- No OIDC token exchange telemetry.
