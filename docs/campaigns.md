# Adversary Campaigns

A campaign is an ordered, deterministic YAML specification of an attack path. Each step
records a technique, expected detections, evidence references, and a gap reason when no
detection exists.

## Three evaluation layers

1. **Static mapping.** Campaign steps map techniques to expected detections.
2. **Rule-fixture support.** Each expected detection passes or fails its own fixture
   evaluation. `edl campaign report` writes `reports/campaign-coverage.md`.
3. **Campaign-instance execution.** `edl campaign execute` loads executable instances
   from `campaigns/instances/`, runs their scenario events through the normal detection
   query and correlation path, and compares actual findings with independently declared
   ground truth. It writes `reports/campaign-execution.md`.

The historical 47 of 49 figure is rule-fixture support. It is not campaign-instance
recall.

## Instance model

Each instance declares:

- a stable instance identifier and campaign identifier,
- a synthetic scenario identity,
- scenario events and their source fixtures,
- expected detections per step,
- expected entity attribution where declared,
- expected evidence identities,
- an expected status of validated, partial, missed, unobservable, or not executed,
- an observability gap when no detection is expected.

The executor runs the normal OpenSearch query and correlation path. A candidate query
hit does not count as a completed finding. A finding that satisfies a detection but
fails the declared entity constraint does not satisfy the step.

## Current execution result

- Instances: 10
- Steps: 49
- Validated: 43
- Partial: 0
- Missed: 4
- Unobservable: 2

The missed steps are retained as evidence rather than being converted into fixture
support. The unobservable steps are the Kubernetes host-escape and ransomware encryption
gaps.

CMP-008 is additionally exercised by `authority/scenarios/`, which covers authorized,
denied, unauthorized, expired, conflicting, and incomplete authority conditions. See
[Agent Authority](agent-authority.md).

## Three-state ATT&CK Navigator

`reports/attack-navigator.json` uses three states:

- No rule: the technique appears only as a campaign gap.
- Rule tested: a tested detection maps to the technique.
- Fixture-supported: a campaign step has expected detections whose fixture support
  passes.

The layer is a mapping view. It does not display campaign-instance execution as
empirical ATT&CK coverage.

## Campaigns

| ID | Name | Primary domains |
|---|---|---|
| CMP-001 | Identity to cloud persistence | identity, cloud |
| CMP-002 | Endpoint to cloud credential access | endpoint, cloud |
| CMP-003 | SaaS mailbox takeover | identity, SaaS |
| CMP-004 | OAuth to file and Teams data access | identity, SaaS |
| CMP-005 | macOS to SaaS session theft to cloud | endpoint, identity, cloud |
| CMP-006 | Kubernetes to cloud credential access | Kubernetes, cloud |
| CMP-007 | CI/CD supply chain to cloud | SaaS, cloud |
| CMP-008 | AI agent or MCP authority and data exfiltration | agent, SaaS |
| CMP-009 | Ransomware precursor | endpoint |
| CMP-010 | Insider data exfiltration | SaaS |

## Gaps

CMP-006 records a host-escape gap for T1611. CMP-009 records an encryption gap for T1486.
Both are prioritized in the threat model and the rejected catalog where applicable.
