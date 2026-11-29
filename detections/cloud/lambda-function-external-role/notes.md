# Detection Notes — DET-CLD-004

## Hypothesis

A Lambda function configured with an execution role from another AWS account can provide cross-account execution, persistence, or a path into the role's account. The function runs in the recipient account but assumes a role controlled elsewhere.

## Query design

The native query requires:

- `source = aws-cloudtrail`
- `service = lambda.amazonaws.com`
- `action` in `CreateFunction` or `UpdateFunctionConfiguration`
- `result = success`
- `function_role_external = true`

The CloudTrail normalizer extracts `function_name`, `function_runtime`, `function_role_arn`, code location fields, and compares the role ARN account with `recipientAccountId`. The native query uses the derived `function_role_external` field. Code-only updates are excluded because they do not change the execution role.

The raw request body remains in `raw` and is not indexed. The Sigma rule represents the Lambda operation; the role-account comparison is defined by the normalizer and native query.

## Tuning history

| Version | Change | Reason |
|---|---|---|
| 1.0.0 | Initial detection | Cover Lambda functions configured with external execution roles |

## Test corpus

The package contains 15 synthetic events, five per fixture class:

- 5 positive events: external execution roles on function creation and configuration updates, including S3 and image code.
- 5 negative events: same-account role, failed creation, code-only update, same-account configuration update, and an unrelated Lambda permission change.
- 5 benign events: normal deployments, configuration changes, code updates, and a read-only lookup.

## Known gaps

- The detection evaluates the execution role account, not the role's permissions or trust policy.
- A multi-account deployment platform can legitimately centralize Lambda roles.
- Code source trust is not evaluated; an external S3 bucket or public image is not alerted on by itself.
- A function can be modified through other APIs or deployment frameworks that are not modeled.
- The detection observes configuration, not whether the function executed or what it accessed.
- The Sigma representation does not execute the role-account comparison.

## Next tuning step

Correlate external-role functions with `Invoke` activity, add code-source and layer provenance, and evaluate the role's trust and permission scope.
