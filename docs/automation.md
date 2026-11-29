# Approval-Gated Response

The response layer demonstrates containment safety without touching real systems. Every
action is simulated, approval gated, audited, idempotent, verified, and reversible.

```mermaid
sequenceDiagram
    participant R as Responder
    participant A as Approval issuer
    participant P as Playbook runner
    participant L as Audit log
    R->>A: Request scoped token
    A-->>R: Token with role, expiry, nonce
    R->>P: Run playbook with token
    P->>P: Validate token and idempotency key
    P->>L: Record plan, verification, rollback
    P-->>R: Simulated run
    R->>P: Rollback by run id
    P->>L: Record rollback
```

## Playbooks

| ID | Name | Approval role |
|---|---|---|
| PB-001 | Identity compromise containment | identity-incident-commander |
| PB-002 | OAuth application containment | identity-incident-commander |
| PB-003 | Cloud key containment | cloud-incident-commander |

Each playbook declares actions, whether an action is destructive, a verification step,
and a rollback step. The runner never calls an external system.

## Token model

A token contains the playbook ID, approver, role, issue time, expiry, and nonce. The
runner rejects a token for another playbook, a wrong role, a missing approver, an invalid
or expired expiry, or a missing nonce. A second run with the same nonce returns the
original run instead of repeating it.

## Commands

```bash
edl playbook validate
edl playbook list
edl playbook issue --id PB-001 --approver responder --role identity-incident-commander
edl playbook run --id PB-001 --token-file token.json --dry-run
edl playbook run --id PB-001 --token-file token.json --apply
edl playbook rollback --run-id PB-001-<nonce>
```

The audit log is `lab/data/playbooks/audit.jsonl`. Run records are local and ignored by
git.

## Safety boundary

`--apply` means "simulate apply". It does not suspend a user, revoke a grant, deactivate
a key, or block a destination. A production integration would require separate approval,
credential isolation, and verification.
