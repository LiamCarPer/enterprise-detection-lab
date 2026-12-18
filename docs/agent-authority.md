# Agent Authority Lineage

v1.1.0 adds an authority-lab implementation for delegated agent operations. The goal is
not to infer model intent. The goal is to reconstruct whose authority was exercised, under
which policy version, through which delegation chain, against which resource, with which
observable outcome, and with what evidence quality.

## Architecture

```mermaid
flowchart LR
    Human[Human principal] --> Runtime[Agent runtime]
    Runtime --> Gateway[Tool gateway]
    IdP[Mock identity provider] --> Runtime
    Policy[Policy evaluator] --> Gateway
    Gateway --> Resource[Synthetic resource service]
    Resource --> Egress[Egress observer]
    Runtime --> Telemetry[Independent telemetry]
    IdP --> Telemetry
    Gateway --> Telemetry
    Policy --> Telemetry
    Resource --> Telemetry
    Egress --> Telemetry
    Telemetry --> Lineage[Authority lineage engine]
    Lineage --> Assessment[Authority assessment]
    Assessment --> Detection[Existing agent detections]
    Detection --> Investigation[Flagship investigation]
```

Each producer emits only facts it is positioned to observe:

| Producer | Source | Facts |
|---|---|---|
| Identity issuer | `agent-identity` | Principal assertion, delegation grant, credential reference |
| Tool gateway | `agent-tool-gateway` | Tool request, tool identity, registration, requested action and resource |
| Policy evaluator | `agent-policy` | Authorization decision, policy version, decision reason |
| Resource service | `agent-resource` | Actual resource operation and result |
| Egress observer | `agent-egress` | Destination, data sensitivity, transfer result |

The agent runtime does not declare authorization success as authoritative. A credential
reference is opaque and never contains credential material.

## Canonical authority model

The authority model represents:

- tenant-scoped principal
- agent instance and workload identity
- session and initiating principal
- delegation grant with actions, resource scope, audience, validity, revocation, parent
  grant, and policy version
- opaque credential reference
- tool identity, provider, version, registration state, schema digest, trust, and scope
- authorization decision with policy version and effective grant
- resource operation with resource classification and result
- egress operation with destination classification and result
- provenance for every material edge

Relationships are reconstructed from observed events:

```text
principal -> session -> agent instance -> workload identity
principal -> delegation grant -> credential reference -> agent instance
agent instance -> tool -> authorization decision -> resource operation -> egress
```

Missing and conflicting relationships remain visible. A tenant mismatch is a conflict, not
a join.

## Assessment dimensions

Findings keep separate dimensions:

| Dimension | Values |
|---|---|
| Behavioral | expected, suspicious, unresolved |
| Authorization | authorized, unauthorized, indeterminate, not applicable |
| Operation | requested, denied, executed, failed, unknown |
| Evidence | sufficient, partial, conflicting, missing |
| Finding | confirmed unauthorized operation, authorized operation, denied operation, indeterminate, insufficient evidence |

A denied request is not a successful unauthorized operation. An authorized operation can
still be behaviorally suspicious. Missing policy evidence produces an indeterminate
finding. The model does not claim attacker or model intent.

## Local authority lab

`authority/scenarios/*.yaml` defines deterministic scenarios:

- authorized delegated operation
- prohibited request correctly denied
- unauthorized operation outside delegated scope
- suspicious behavior within authorized scope
- expired delegation
- conflicting identity attribution
- missing policy evidence
- incomplete resource and egress evidence
- unauthorized external transfer
- cross-tenant grant attribution

`edl authority report` writes `reports/agent-authority-assessment.md`.
`edl authority evaluate` writes `reports/agent-authority-evaluation.md`.

The evaluation currently covers 10 scenarios with 3 confirmed unauthorized operations, 0
false confirmations, 0 cross-tenant false joins, and 6 complete lineage reconstructions.
Four scenarios intentionally retain partial or conflicting evidence.

## OAuth authority mapping

`edl authority oauth` maps OAuth consent and application access evidence into the common
authority model. It keeps the user principal, consent application, stable application ID,
scopes, and observed mail-access application separate. Token issuance, exchange, refresh,
and credential material are not invented where the telemetry cannot observe them. See
`reports/oauth-authority-lineage.md`.

## Trust boundaries and non-goals

- The local identity provider, policy evaluator, resource service, and egress observer are
  synthetic and run in one process. They are logically independent producers, not
  production security controls.
- Actual credential material, prompt text, completion text, and real resources are never
  collected.
- The lab does not perform real cloud enforcement or autonomous containment.
- It does not prove model intent, prompt injection, or production efficacy.
- Response recommendations remain simulated and non-destructive.

## Evidence

- `authority/scenarios/`
- `reports/agent-authority-assessment.md`
- `reports/agent-authority-evaluation.md`
- `investigations/14-ai-agent-mcp-data-exfiltration/`
- `telemetry/sources/agent-*.yaml`
