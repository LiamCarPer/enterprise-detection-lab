# Runbook — S3 Bucket Public Access Enabled

## Alert meaning

An S3 bucket ACL, bucket policy, or public-access-block change enabled public access or removed a public-access protection. The bucket may expose data or accept unauthorized uploads.

## Triage

1. Identify the bucket, initiating identity, source IP, user agent, account, and region.
2. Review the operation, previous configuration, and current public-access state.
3. Determine whether the bucket is approved for public access and what data it contains.
4. Review bucket policy principals, ACL grants, and public-access-block settings.
5. Check for object uploads, downloads, or external access after the change.
6. Review other S3, IAM, and logging changes by the same identity.
7. Check whether the change matches a documented website, file-exchange, or exception workflow.

## Evidence

- `event_id`, `event_time`, `user`, `identity_type`, `src_ip`, `account`, and `region`
- `action`, `bucket_name`, `bucket_policy_parsed`, `bucket_public`, and `public_access_block_disabled`
- `s3_public_access` and `s3_public_access_reasons`
- Request body with ACL grants, bucket policy, or public-access-block configuration
- Object access and upload activity after the change
- Data classification, change ticket, or exception reference

## Escalation

Escalate when:

- The bucket is not approved for public access.
- The bucket contains customer, financial, credential, or regulated data.
- Public write or full-control access is enabled.
- The public-access block was deleted or weakened.
- Objects were downloaded or uploaded after the change.
- The same identity made other resource, IAM, or logging changes.

## Containment

- Restore the previous ACL, bucket policy, and public-access-block configuration.
- Remove public grants and block public access.
- Review and remove unauthorized objects.
- Rotate credentials if the change is unauthorized.
- Preserve CloudTrail and S3 access logs before remediation.
- Add the bucket to an approved-public-bucket inventory if justified.

## False positives

- An approved public website bucket with a documented data classification.
- A temporary public bucket used for a controlled file exchange.
- A public-access block change approved through a security exception.
- A policy that appears public but is constrained by conditions.

## Closure

Record the bucket, data classification, previous and current access state, approval or exception reference, object activity, and final decision. Allow-list the specific bucket and public-access purpose, not all public-access changes.

## References

- AWS CloudTrail S3 bucket ACL, bucket policy, and public-access-block operations
- AWS S3 Block Public Access
- MITRE ATT&CK T1530 — Data from Cloud Storage
