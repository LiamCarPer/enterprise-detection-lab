# Adversary Campaigns

A campaign is an ordered, deterministic YAML specification of an attack path. Each step
records a technique, expected detections, evidence references, and a gap reason when no
detection exists.

## Coverage model

- Strict coverage: every expected detection for a step passes.
- Lenient coverage: at least one expected detection passes.
- A step with no expected detection is a documented gap.

`edl campaign report` computes both rates from committed metrics and writes
`reports/campaign-coverage.md`. The lab test suite re-evaluates the expected detections
against OpenSearch.

## Three-state ATT&CK Navigator

`reports/attack-navigator.json` uses three states:

- No rule: the technique appears only as a campaign gap.
- Rule tested: a tested detection maps to the technique.
- Emulation validated: a campaign step with expected detections is covered.

The layer avoids parent-technique inflation by using the technique values declared in
detection metadata and campaign steps.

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
| CMP-008 | AI agent or MCP to data exfiltration | agent, SaaS |
| CMP-009 | Ransomware precursor | endpoint |
| CMP-010 | Insider data exfiltration | SaaS |

## Gaps

CMP-006 records a host-escape gap for T1611. CMP-009 records an encryption gap for T1486.
Both are prioritized in the threat model and the rejected catalog where applicable.
