# v1.1.1 Release Notes

## Patch

v1.1.1 fixes a CI-only investigation test assumption. The test counted note evidence as
though every evidence item must produce an OpenSearch hit. It now counts only query-backed
evidence. No detection, authority-model, or runtime behavior changed.

## Scope

v1.1.0 introduced the Agent Authority Lineage flagship. It preserves the 55-package detection
ceiling and does not claim model intent, production enforcement, or autonomous response.

## What changed

### Canonical authority model

- Added tenant-scoped principals, agent instances, sessions, delegation grants, opaque
  credential references, tools, authorization decisions, resource operations, and egress
  observations.
- Grants carry actions, resource scope, audience, validity, revocation, parent grant, and
  policy version.
- Credential material is never stored.

### Independent telemetry producers

- Added five authority-lab sources: `agent-identity`, `agent-tool-gateway`,
  `agent-policy`, `agent-resource`, and `agent-egress`.
- Each producer emits only the facts it is positioned to observe.
- The agent runtime cannot establish authorization success on its own.

### Lineage reconstruction

- Added bounded authority-chain reconstruction with explicit missing and conflicting
  relationships.
- Tenant mismatches, invalid credentials, expired or revoked grants, and mismatched
  delegates remain visible.
- The model separates observed, inferred, conflicting, and missing relationships.

### Authority-aware conclusions

- Findings keep behavioral, authorization, operation, and evidence dimensions separate.
- A denied request is not a successful unauthorized operation.
- Authorized operations can still be behaviorally suspicious.
- Missing or conflicting evidence produces an indeterminate or insufficient-evidence
  finding.
- Findings retain their supporting evidence and lineage.

### Existing agent detections

- All six existing agent detection IDs remain unchanged.
- Detection metadata and runbooks now declare authority assessment alongside behavioral
  predicates.
- No new detection IDs were added.

### Flagship campaign and investigation

- Extended CMP-008 to describe authority-aware agent evaluation.
- Updated INV-014 with execution-backed authority evidence, explicit claims, and
  authorized, denied, unauthorized, conflicting, and incomplete scenario outcomes.
- Added a non-destructive response recommendation path.

### Agent security evaluation

- Added 10 deterministic authority scenarios covering authorized, denied, unauthorized,
  expired, conflicting, missing-policy, incomplete-resource, and cross-tenant conditions.
- Added execution-backed classification and confusion metrics.
- Added `reports/agent-authority-assessment.md` and
  `reports/agent-authority-evaluation.md`.

## Validation

- `edl authority evaluate`: 10 scenarios, 10/10 authorization, operation, evidence, and
  finding classification; 3 true positives; 0 false positives; 0 false confirmations; 0
  cross-tenant false joins; 6/10 complete lineage.
- `make check`: 980 tests passed, 77 deselected, 93.31 percent statement coverage.
- `make test-opensearch`: 75 tests passed.
- Clean-clone reproduction: performed on the committed release candidate after evidence generation.
- Remote CI: not run; this is a local release candidate.

## Known limitations

- The authority lab runs synthetic producers in one local process. They are logically
  independent but not production security boundaries.
- Lineage is incomplete for scenarios that intentionally omit policy, resource, or egress
  evidence.
- The model does not infer prompt injection or attacker intent.
- Metrics remain synthetic and are not production efficacy claims.
- No independently authored corpus exists.
- Response actions remain simulated.

## Inspect first

1. `docs/agent-authority.md`
2. `reports/agent-authority-assessment.md`
3. `reports/agent-authority-evaluation.md`
4. `authority/scenarios/`
5. `investigations/14-ai-agent-mcp-data-exfiltration/`
6. `release/evidence/1.1.1/evidence.json`
