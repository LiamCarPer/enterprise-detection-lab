# Detection Notes — DET-CLD-005

## Hypothesis

Attaching the AWS `AdministratorAccess` policy or an inline policy that allows wildcard actions and resources can provide privilege escalation or durable persistence. The attachment target matters as much as the policy content.

## Query design

The native query requires:

- `source = aws-cloudtrail`
- `service = iam.amazonaws.com`
- `action` in `AttachUserPolicy`, `AttachRolePolicy`, `AttachGroupPolicy`, `PutUserPolicy`, `PutRolePolicy`, or `PutGroupPolicy`
- `result = success`
- `policy_broad_permissions = true`

The CloudTrail normalizer extracts the policy ARN or name, the user, role, or group target, and inline policy wildcard flags. `policy_broad_permissions` is true when the attached policy ARN resolves to `AdministratorAccess`, or when an inline policy allows both wildcard actions and wildcard resources. Detach, read-only, and scoped-policy operations do not match.

The raw request body remains in `raw` and is not indexed. The Sigma rule represents the IAM operation; the policy-content decision is defined by the normalizer and native query.

## Tuning history

| Version | Change | Reason |
|---|---|---|
| 1.0.0 | Initial detection | Cover administrator and wildcard IAM policy attachments |

## Test corpus

The package contains 15 synthetic events, five per fixture class:

- 5 positive events: `AdministratorAccess` attached to roles, users, and groups, plus inline wildcard policies attached to a role and user.
- 5 negative events: read-only policy, scoped inline policy, failed admin attachment, detach, and a broad but non-administrator managed policy.
- 5 benign events: security-audit and read-only attachments, scoped role and group policies, and a read-only policy listing.

## Known gaps

- `PowerUserAccess` and other broad managed policies are not alerted on unless they resolve to `AdministratorAccess`.
- Inline policy conditions, NotAction, NotResource, and wildcard patterns beyond `*` are not evaluated.
- The detection observes the attachment, not whether the permissions were used.
- Temporary or break-glass administrative access can be legitimate.
- Policy versions created without an attachment are not covered.
- The Sigma representation does not execute the policy-content parsing.

## Next tuning step

Correlate broad policy attachments with subsequent privileged API calls, add a managed-policy allowlist, and evaluate policy conditions and NotAction or NotResource variants.
