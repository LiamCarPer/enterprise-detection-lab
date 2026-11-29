# Runbook — Lambda Function Code From Unapproved Source

## Alert meaning

A Lambda function was created or its code was updated from an S3 bucket or container registry that is not approved in `config/cloud.yaml`. The deployment may introduce malicious code, persistence, or a supply-chain compromise.

## Triage

1. Identify the initiating identity, source IP, user agent, account, and region.
2. Review the function name, runtime, code source, and previous code version.
3. Confirm whether the source is intentionally new and whether the cloud configuration is stale.
4. Review the S3 bucket owner, object version, checksum, and access controls.
5. Review the image registry, repository, tag, digest, and signature.
6. Check for function invocation after deployment and any downstream access.
7. Review deployment-pipeline logs and other Lambda or IAM changes by the same identity.

## Evidence

- `event_id`, `event_time`, `user`, `identity_type`, `src_ip`, `account`, and `region`
- `action`, `function_name`, `function_runtime`, and `function_role_arn`
- `function_code_source`, `function_code_s3_bucket`, `function_code_s3_key`, and `function_code_image_uri`
- `function_code_approved`
- Previous and current code versions
- Invocation activity after deployment
- Deployment-pipeline logs and change reference

## Escalation

Escalate when:

- The source is not approved and no change record exists.
- The function is invoked after deployment.
- The code source is a public bucket or registry.
- The function uses a broad execution role or accesses sensitive data.
- The same identity made other Lambda, IAM, or logging changes.
- The image or object cannot be verified.

## Containment

- Revert the function to the approved code version.
- Disable or remove the function if it is unauthorized.
- Revoke credentials used for the deployment if compromised.
- Preserve code, configuration, and invocation logs for evidence.
- Add the source to `config/cloud.yaml` only after review.
- Review downstream data access and other functions from the same source.

## False positives

- An approved deployment pipeline that uses a new bucket or registry not yet added to the configuration.
- A migration or break-glass deployment from a temporary source.
- A vendor integration with a documented code source.

## Closure

Record the source, function, code version, digest or checksum, approval reference, invocation activity, and final decision. Allow-list the specific bucket or registry, not all deployments.

## References

- AWS CloudTrail CreateFunction and UpdateFunctionCode
- AWS Lambda deployment packages and container images
- MITRE ATT&CK T1098 — Account Manipulation
- MITRE ATT&CK T1525 — Implant Internal Image
