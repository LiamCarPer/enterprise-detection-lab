# Detection Notes — DET-CLD-006

## Hypothesis

Enabling public access on an S3 bucket can expose stored data, allow unauthorized uploads, or create a durable exfiltration path. The change can be intentional for a public website or malicious for data exposure.

## Query design

The native query requires:

- `source = aws-cloudtrail`
- `service = s3.amazonaws.com`
- `action` in `PutBucketAcl`, `PutBucketPolicy`, `DeletePublicAccessBlock`, or `PutPublicAccessBlock`
- `result = success`
- `s3_public_access = true`

The CloudTrail normalizer records the bucket name and derives public-access reasons:

- `acl` for public-read, public-read-write, authenticated-read, or AllUsers/AuthenticatedUsers grants
- `policy` for an allow statement with a wildcard principal
- `public_access_block` for a deleted block or a block configuration with any protection disabled

The raw request body remains in `raw` and is not indexed. The Sigma rule represents the S3 operation; public-access evaluation is defined by the normalizer and native query.

## Tuning history

| Version | Change | Reason |
|---|---|---|
| 1.0.0 | Initial detection | Cover S3 bucket public-access changes |

## Test corpus

The package contains 15 synthetic events, five per fixture class:

- 5 positive events: public-read ACL, AllUsers ACL grant, public bucket policy, deleted public-access block, and disabled public-access block.
- 5 negative events: private ACL, same-account policy, enabled public-access block, failed public ACL, and object-level ACL.
- 5 benign events: private ACL, scoped policy, enabled public-access block, and read-only bucket operations.

## Known gaps

- Public access through object ACLs, presigned URLs, or bucket website configuration is not covered.
- A public bucket can be legitimate and requires data-classification context.
- Policy conditions, NotPrincipal, and source restrictions are not evaluated beyond wildcard principals.
- The detection observes the configuration change, not whether objects were accessed.
- A public-access block change can be approved as a security exception.
- The Sigma representation does not execute the public-access parsing.

## Next tuning step

Add object-level public ACLs, presigned URL context, bucket website configuration, and a data-classification allowlist for approved public buckets.
