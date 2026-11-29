# Runbook — IAM Policy With Administrator or Wildcard Permissions Attached

## Alert meaning

A user, role, or group was granted the AWS `AdministratorAccess` policy or an inline policy allowing wildcard actions and wildcard resources. The change can provide privilege escalation or durable persistence.

## Triage

1. Identify the initiating identity, source IP, user agent, account, and region.
2. Identify the policy ARN or name and the user, role, or group target.
3. Review the policy document or managed policy version.
4. Confirm whether the attachment matches an approved administrative or break-glass workflow.
5. Review the target's recent activity and any assumed roles or sessions.
6. Check for subsequent privileged API calls, resource changes, or logging changes.
7. Review other IAM changes by the same identity and source IP.

## Evidence

- `event_id`, `event_time`, `user`, `identity_type`, `src_ip`, `account`, and `region`
- `action`, `policy_arn`, `policy_name`, and `policy_attachment_target`
- `policy_document_parsed`, `policy_wildcard_action`, `policy_wildcard_resource`, and `policy_admin_arn`
- `policy_broad_permissions`
- Policy document or managed policy version
- Target principal activity after the attachment
- Change ticket or break-glass reference

## Escalation

Escalate when:

- The attachment is not tied to an approved workflow.
- The target is a human user rather than a constrained service role.
- The policy allows wildcard actions and resources.
- The target performs privileged or data-access operations afterward.
- The same identity made other persistence, logging, or credential changes.

## Containment

- Detach the broad policy and revert the target to its approved permissions.
- Revoke sessions and credentials associated with the target.
- Review resources changed by the target after the attachment.
- Preserve CloudTrail evidence before modifying the policy or target.
- Add a managed-policy allowlist and require approval for administrative attachments.
- Reset the initiating identity's credentials if the change is unauthorized.

## False positives

- Approved administrative role setup with a documented change record.
- A break-glass role created during an incident.
- Automation that attaches a broad policy to a constrained service role.
- A temporary policy later replaced by a scoped policy.

## Closure

Record the target, policy, previous permissions, approval reference, subsequent activity, and final decision. Allow-list the specific automation identity and policy, not all administrative attachments.

## References

- AWS CloudTrail AttachRolePolicy, AttachUserPolicy, AttachGroupPolicy, PutRolePolicy, PutUserPolicy, and PutGroupPolicy
- AWS IAM policies and permissions
- MITRE ATT&CK T1098.003 — Additional Cloud Roles
