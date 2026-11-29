# Runbook: High-Severity GuardDuty Finding or Detector Suppression

## Alert meaning

Detects GuardDuty findings at severity seven or higher and modeled detector suppression events.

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

- A confirmed benign penetration test with a change record.
- A detector suppression approved during a documented maintenance window.

## Closure

Document the decision, evidence, containment actions, verification, rollback, and any tuning.

## References

- MITRE ATT&CK: T1078, T1562.008
- Repository artifact model and detection testing guide.
