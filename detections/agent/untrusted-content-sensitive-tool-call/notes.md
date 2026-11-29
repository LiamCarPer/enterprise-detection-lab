# Notes: Untrusted Content Followed by Sensitive Tool Call

## Design

Correlates an untrusted content ingestion event with a subsequent untrusted or sensitive tool invocation in the same agent session within ten minutes.

## Data

The fixtures are synthetic and generated for this repository. No production, customer, employer, or confidential data is present.

## Known gaps

- The detection is validated against a small synthetic corpus.
- The native OpenSearch query is the tested path. Sigma translation is validated separately.
- Correlation windows and entity grouping are simplified for the lab.
- Production prevalence and cost are assumptions, not measured values.

## Tuning

Review the fixtures, benign baseline, and drift status together before promotion to production.
