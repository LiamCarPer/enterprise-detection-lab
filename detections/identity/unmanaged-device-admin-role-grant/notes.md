# Notes: Unmanaged Device Sign-In Followed by Admin Role Grant

## Design

Correlates a successful Okta sign-in from an unmanaged device with a successful admin privilege grant for the same user within thirty minutes.

## Data

The fixtures are synthetic and generated for this repository. No production, customer, employer, or confidential data is present.

## Known gaps

- The detection is validated against a small synthetic corpus.
- The native OpenSearch query is the tested path. Sigma translation is validated separately.
- Correlation windows and entity grouping are simplified for the lab.
- Production prevalence and cost are assumptions, not measured values.

## Tuning

Review the fixtures, benign baseline, and drift status together before promotion to production.
