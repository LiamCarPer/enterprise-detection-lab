# Threat Hunts

Hunts are hypothesis-driven investigations, not alert triage. Each package records the
hypothesis, data sources, query, findings, outcome, and limitations.

## Outcomes

| Outcome | Meaning |
|---|---|
| converted | The hunt produced a tested detection. |
| telemetry-gap | The behavior is important, but the required telemetry is missing. |
| negative | The hypothesis did not hold in the available corpus. |
| inconclusive | Evidence is insufficient to accept or reject the hypothesis. |

## Current hunts

| ID | Hypothesis area | Outcome | Detection |
|---|---|---|---|
| HUNT-001 | MFA fatigue and push bombing | converted | DET-IDN-013 |
| HUNT-002 | AI agent untrusted tool trust | converted | DET-AGT-004 |
| HUNT-003 | macOS browser session collection | telemetry gap | none |
| HUNT-004 | DNS tunneling | negative | none |
| HUNT-005 | Azure PIM bypass | converted | DET-CLD-008 |
| HUNT-006 | GitHub workflow tampering | converted | DET-SAA-010 |
| HUNT-007 | Kubernetes host escape | telemetry gap | none |
| HUNT-008 | Insider DLP bypass | inconclusive | none |

`edl hunt validate` checks outcome and conversion links. `edl hunt report` writes
`reports/hunt-results.md`.

## Method

The packages use a PEAK-style loop: scope the question, identify data, test the
hypothesis, record the result, and feed gaps into detection or telemetry work. The lab
does not perform live hunting against production telemetry.
