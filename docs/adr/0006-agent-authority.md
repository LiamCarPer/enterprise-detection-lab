# ADR 0006: Authority lineage before agent conclusions

## Context

The v1.0 agent detections identify suspicious behavioral sequences from a single modeled
runtime source. A suspicious sequence does not establish whether the action was authorized,
denied, completed, or observed with sufficient evidence. The next agent flagship must
distinguish behavior from authority and operation outcome.

## Decision

Introduce a canonical delegated-authority model and an authority lineage engine. The
model is tenant-scoped and separates principal, agent instance, session, delegation grant,
credential reference, tool, authorization decision, resource operation, and egress
observation.

The local authority lab emits independent producer events from an identity issuer, tool
gateway, policy evaluator, resource service, and egress observer. The engine reconstructs
relationships from observed evidence. Detections and investigations consume the
assessment; the agent runtime cannot declare its own authorization success.

Findings keep behavioral, authorization, operation, and evidence dimensions separate. A
denied request is not a successful unauthorized operation, and missing policy evidence is
indeterminate rather than malicious or authorized.

## Consequences

- Agent findings become explainable in terms of authority and evidence quality.
- The lab adds five source contracts and a new evaluation surface.
- The model remains synthetic and does not prove production efficacy.
- Existing detection IDs and the 55-package ceiling are preserved.
- Late-arriving evidence requires an explicit finding revision rather than silent mutation.
