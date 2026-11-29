# ADR 0004: Response automation is approval gated and simulated

## Status

Accepted.

## Context

Containment actions can suspend identities, revoke grants, deactivate keys, and block
destinations. Autonomous destructive action is unsafe in a lab and unacceptable in a
reference implementation.

## Decision

Every playbook requires a scoped approval token with an approver, role, expiry, and
nonce. Execution is simulated by default. A run records an audit event, action plan,
verification, and rollback. No playbook performs a real external change.

## Consequences

- The response model is reviewable without live cloud or identity access.
- The approval flow, idempotency, audit, and rollback are executable.
- Real containment integration remains out of scope.
