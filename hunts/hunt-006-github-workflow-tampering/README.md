# GitHub Workflow Tampering

## Hypothesis

A workflow file change by a non-approved actor can inject code into CI/CD.

## Method

Query the listed synthetic sources, review the evidence, and record the outcome.

## Findings

- Synthetic GitHub audit events include workflow update actions.
- The workflow change pattern was converted into a detection.

## Outcome

converted (converted to DET-SAA-010)
