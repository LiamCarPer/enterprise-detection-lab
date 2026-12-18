# Approval-Gated Response

The response layer demonstrates containment safety without touching real systems. Every
action is simulated against a bounded local resource registry, authenticated by a signed
approval, scoped to an exact target and action set, audited, verified, and recoverable.

```mermaid
sequenceDiagram
    participant R as Responder
    participant A as Approval issuer
    participant P as Playbook executor
    participant S as Synthetic state registry
    participant L as Audit log
    R->>A: Request binding for incident, target, and actions
    A-->>R: Signed HS256 approval JWT
    R->>P: Run playbook with approval and expected binding
    P->>P: Verify signature, claims, binding, expiry, and replay ledger
    P->>S: Observe synthetic resource state
    P->>S: Apply allowed local transition
    P->>S: Observe and verify resulting state
    P->>L: Record transition, verification, and recovery semantics
    P-->>R: Completed, failed, or partially applied run
    R->>P: Roll back by run id
    P->>S: Restore reversible state or record compensation requirement
    P->>L: Record rollback evidence
```

## Playbooks

| ID | Name | Approval role |
|---|---|---|
| PB-001 | Identity compromise containment | identity-incident-commander |
| PB-002 | OAuth application containment | identity-incident-commander |
| PB-003 | Cloud key containment | cloud-incident-commander |

Each playbook declares its approval role, token TTL, policy version, and actions. Each
action declares a type, resource type, destructive flag, verification statement, and
recovery guidance. The executor never calls an external system.

## Approval model

Approvals are standard JSON Web Tokens signed with HS256 using PyJWT and the committed
synthetic key in `lab/keys/`. The key is public, non-secret, and valid only for this local
simulation. It provides no production authentication. The issuer and executor are separate
modules and responsibilities: `src/edl/approvals.py` mints tokens and
`src/edl/approval_verifier.py` verifies them without issuing or broadening authorization.

A signed approval binds:

- approval identifier and nonce
- incident identity
- playbook identity
- exact target type and target identity
- allowed action set
- approver identity and role
- policy version
- issuance, not-before, and expiration times

The executor rejects modified tokens, unknown keys or key IDs, wrong issuers or audiences,
wrong playbooks, wrong incidents, wrong targets, wrong action sets, wrong roles, wrong
policy versions, expired or not-yet-valid approvals, and agent-originated approvals.
Agent output cannot authorize its own containment action.

Replay policy is explicit:

- A dry-run verifies the approval and planned transitions without mutating synthetic state
  and without consuming the approval.
- A state-changing run consumes the approval once in a local replay ledger.
- Repeating the same valid state-changing request returns the existing run instead of
  applying actions again.
- Reusing a consumed approval for a dry-run, a different request, or reusing a consumed
  nonce is rejected.

## Synthetic resource state machine

`src/edl/response_state.py` stores harmless synthetic representations of identities,
sessions, OAuth grants, service identities, credential references, permissions, and
destination policies in `lab/data/playbooks/state.json`. State is validated against
`schemas/response-state.schema.json`.

Each applied action follows an explicit sequence: validate prerequisites, observe initial
state, apply one allowed local transition, observe resulting state, verify the transition,
record attributable audit evidence, and expose recovery semantics. Missing targets fail
closed. Unexpected state conflicts fail. A verification failure marks the run failed or
partially applied and cannot report success.

Reversible actions, such as disabling an identity or blocking a destination, restore the
recorded before state during rollback and verify the restoration. Irreversible actions,
such as revoking sessions or rotating a secret, are not represented as trivially
reversible. Rollback records an explicit compensation requirement and marker, such as
reauthentication required, replacement credential required, or a fresh consent approval
required.

## Concurrency and partial failures

`state.json`, run records, and the append-only `audit.jsonl` are protected by an exclusive
local file lock and atomic temporary-file replacement. Concurrent requests cannot duplicate
a protected transition. A run that fails after applying some actions is recorded as
`partially_applied`, with applied actions, not-applied actions, before and after state, and
failure reason preserved. Interrupted runs remain `running` until recovery verifies the
current resource state; unverified recovery cannot be marked completed. Repeated rollback
is idempotent.

Run states include `planned`, `running`, `completed`, `failed`, `partially_applied`,
`rolled_back`, and `compensation_required`. All runs remain local and simulated.

## Recovery example

If execution is interrupted after a local transition is persisted, the run record remains
`running` with the action marked `applied_unverified`. `edl playbook recover` reads the
current synthetic resource state and replays the transition check. If the current state
matches the expected result, the action is marked verifiable and the run becomes
`completed` only when all requested actions verify, otherwise it remains
`partially_applied`. If the current state does not match, recovery records the mismatch,
marks the run failed or partially applied, and never reports success. A completed run can
still be rolled back; irreversible actions become explicit compensation requirements.

## Commands

```bash
edl playbook validate
edl playbook list
edl playbook seed --target-type identity --target-id analyst@example.test
edl playbook issue --id PB-001 --incident INC-2026-001 \
  --target-type identity --target-id analyst@example.test \
  --approver responder --role identity-incident-commander
edl playbook run --id PB-001 --token-file token.json --dry-run
edl playbook run --id PB-001 --token-file token.json --apply
edl playbook rollback --run-id PB-001-<nonce>
edl playbook recover
edl playbook state
```

The audit log is `lab/data/playbooks/audit.jsonl`. Run records, synthetic state, and
locks are local and ignored by git.

## Safety boundary

`--apply` means "simulate apply" against the local synthetic registry. It does not suspend
a user, revoke a grant, deactivate a key, or block a destination. A production integration
would require separate approval, credential isolation, external effect verification, and
its own threat model. The synthetic JWT key and local issuer are not production controls.
