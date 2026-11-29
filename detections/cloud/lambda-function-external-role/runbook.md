# Runbook — Lambda Function Configured With External Execution Role

## Alert meaning

A Lambda function was created or reconfigured to use an execution role from another AWS account. The function runs in the recipient account but assumes a role controlled elsewhere, which can support cross-account execution or persistence.

## Triage

1. Identify the initiating identity, source IP, user agent, account, and region.
2. Review the function name, runtime, code location, and previous execution role.
3. Identify the external account and role ARN.
4. Confirm whether the change matches an approved multi-account deployment or vendor workflow.
5. Review the external role's trust policy and permissions.
6. Check for `Invoke` activity after the configuration change.
7. Review other Lambda, IAM, and CloudTrail changes by the same identity.

## Evidence

- `event_id`, `event_time`, `user`, `identity_type`, `src_ip`, `account`, and `region`
- `action`, `function_name`, `function_runtime`, and `function_role_arn`
- `function_role_account` and `function_role_external`
- `function_code_s3_bucket`, `function_code_s3_key`, and `function_code_image_uri`
- Previous function configuration and execution role
- `Invoke` activity and downstream access
- Change ticket, deployment pipeline, or vendor reference

## Escalation

Escalate when:

- The configuration change is not tied to an approved workflow.
- The external role belongs to an unknown account or has broad permissions.
- The function is invoked after the change.
- The function code comes from an unexpected bucket or image.
- The same identity made IAM, logging, or other persistence changes.

## Containment

- Revert the function to the approved execution role.
- Disable or remove the function if it is unauthorized.
- Review and revoke external role trust and permissions.
- Preserve function configuration and code for evidence.
- Review invocation logs and downstream data access.
- Add the external account or deployment platform to an explicit allowlist after review.

## False positives

- An approved multi-account deployment that centralizes Lambda execution roles.
- A vendor or platform integration with a documented external role.
- A migration or break-glass workflow with an approved change record.

## Closure

Record the external account, role, function, code source, approval reference, invocation activity, and final decision. Allow-list the specific account and role, not all external execution roles.

## References

- AWS CloudTrail CreateFunction and UpdateFunctionConfiguration
- AWS Lambda execution roles
- MITRE ATT&CK T1098 — Account Manipulation
