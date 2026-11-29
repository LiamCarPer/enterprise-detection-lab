# Notes: macOS Browser Credential Store Access by Unsigned Process

## Design

Correlates unsigned execution from a user-writable path with access to a browser credential store on the same host within five minutes.

## Data

The fixtures are synthetic and generated for this repository. No production, customer, employer, or confidential data is present.

## Known gaps

- The detection is validated against a small synthetic corpus.
- The native OpenSearch query is the tested path. Sigma translation is validated separately.
- Correlation windows and entity grouping are simplified for the lab.
- Production prevalence and cost are assumptions, not measured values.

## Tuning

Review the fixtures, benign baseline, and drift status together before promotion to production.
