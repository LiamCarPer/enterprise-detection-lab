# Lessons

- Privilege and runtime evidence are split across audit and Falco.
- The lab does not confirm host escape.
- RBAC changes need an owner and change-record check.

## Detection gaps

- No host filesystem or kernel telemetry.
- No admission controller policy evidence.
- No node-level EDR coverage.

## Telemetry gaps

- No container runtime socket audit.
- No node OS telemetry.
