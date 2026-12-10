# Runbook: Agent Secret Access Outside Allowlist

## Alert meaning

Correlates an agent session with a secret access event where the secret is not allowlisted for that agent.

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

- An approved agent with a documented secret exception during an incident.
- A platform migration that temporarily broadens a secret allowlist.

## Closure

Document the decision, evidence, containment actions, verification, rollback, and any tuning.

## References

- MITRE ATT&CK: T1552.001
- Repository artifact model and detection testing guide.

## Authority assessment

Keep behavioral suspicion separate from authorization and operation outcome. A denied request is not a successful unauthorized operation. Missing or conflicting policy evidence produces an indeterminate finding, not a confirmation. See `reports/agent-authority-assessment.md`.
