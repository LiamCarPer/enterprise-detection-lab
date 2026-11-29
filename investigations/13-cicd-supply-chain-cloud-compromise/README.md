# CI/CD Supply Chain to Cloud Credential Access

## Scenario

A GitHub organization owner change, workflow tampering, and an IAM access key creation describe a synthetic supply-chain path.

## Scope

Domains: saas, cloud. Sources: github-audit, aws-cloudtrail.

## Hypothesis

A source control or CI/CD compromise can be used to reach cloud credentials and establish persistence.

## Evidence

See `meta.yaml` and the `evidence/` directory. Every evidence item is synthetic and hashed.
