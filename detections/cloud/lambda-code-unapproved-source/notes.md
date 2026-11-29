# Detection Notes — DET-CLD-007

## Hypothesis

Deploying Lambda code from an unapproved S3 bucket or container registry can introduce malicious code, persistence, or a supply-chain compromise. Approved source configuration gives the detection enough context to avoid alerting on every deployment.

## Query design

The native query requires:

- `source = aws-cloudtrail`
- `service = lambda.amazonaws.com`
- `action` in `CreateFunction` or `UpdateFunctionCode`
- `result = success`
- `function_code_approved = false`

The CloudTrail normalizer extracts the code source, compares S3 buckets with `approved_lambda_code_buckets` and image URIs with `approved_lambda_image_registries` from [`config/cloud.yaml`](../../../config/cloud.yaml), and sets `function_code_approved`. Configured updates do not change code and are excluded.

The raw request body remains in `raw` and is not indexed. The Sigma rule represents the Lambda operation; source approval is defined by the normalizer and native query.

## Tuning history

| Version | Change | Reason |
|---|---|---|
| 1.0.0 | Initial detection | Cover Lambda code deployments from unapproved sources |

## Test corpus

The package contains 15 synthetic events, five per fixture class:

- 5 positive events: unapproved S3 buckets and public or Docker Hub images on function creation and code update.
- 5 negative events: approved bucket and ECR registry, failed unapproved update, and a configuration-only update.
- 5 benign events: approved bucket and ECR deployments, code updates, and a read-only lookup.

## Known gaps

- Approval depends on the freshness and completeness of `config/cloud.yaml`.
- S3 object version, checksum, and bucket ownership are not evaluated.
- Image digests and signature verification are not evaluated.
- An approved registry can still host malicious or compromised images.
- The detection observes deployment configuration, not code behavior or execution.
- The Sigma representation does not execute source approval.

## Next tuning step

Add S3 object version and checksum pinning, image digest and signature verification, and a deployment-identity allowlist for approved pipelines.
