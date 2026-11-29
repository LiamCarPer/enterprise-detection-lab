# Runbook: macOS Launch Agent Persistence From User-Writable Path

## Alert meaning

Detects a launchd load for a user LaunchAgents property list whose program path is under a user-writable directory.

## Triage

1. Confirm the affected identity, host, application, or agent owner.
2. Review the linked telemetry fields, event time, source, and result.
3. Compare the event with approved change records, inventory, and expected workflows.
4. Pivot to adjacent events for the same identity, session, host, or resource.
5. Decide whether the activity is authorized, suspicious, or malicious.

## Evidence

- Canonical event fields, raw source event, and ingest time.
- Identity, session, device, host, application, or agent context.
- Related events inside the detection window.
- Inventory, ownership, and approval records.

## Escalation

Escalate when the activity is unauthorized, affects privileged identities or production data, or is part of a larger sequence.

## Containment

- Suspend the affected session or token.
- Revoke the application consent or role assignment.
- Disable the affected credential or agent identity.
- Preserve evidence before destructive action.
- Require human approval for every containment step.

## False positives

- A developer tool that installs a user launch agent for an approved workflow.
- An MDM-managed user agent with a documented path.

## Closure

Document the decision, evidence, containment actions, verification, rollback, and any tuning.

## References

- MITRE ATT&CK: T1543.001
- Repository artifact model and detection testing guide.
