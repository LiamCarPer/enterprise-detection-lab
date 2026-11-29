# MFA Fatigue and Push Bombing

## Hypothesis

Repeated denied MFA pushes followed by a successful sign-in can indicate push bombing.

## Method

Query the listed synthetic sources, review the evidence, and record the outcome.

## Findings

- Synthetic Okta events show denied pushes followed by a successful sign-in in the same minute.
- The pattern was converted into a correlation detection with a ten-minute window.

## Outcome

converted (converted to DET-IDN-013)
