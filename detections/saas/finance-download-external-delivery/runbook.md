# Runbook: High-Sensitivity File Download Followed by External Delivery

## Alert meaning

Correlates a Microsoft 365 download of a highly confidential file with a successful external Exchange Online delivery by the same user within one hour.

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

- A user sends a highly confidential report to an approved external auditor.
- A documented data-sharing workflow with an external partner.

## Closure

Document the decision, evidence, containment actions, verification, rollback, and any tuning.

## References

- MITRE ATT&CK: T1567.002, T1048.003
- Repository artifact model and detection testing guide.
