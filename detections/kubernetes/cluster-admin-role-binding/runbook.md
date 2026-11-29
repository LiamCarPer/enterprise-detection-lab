# Runbook — Cluster-Admin RBAC Binding Created or Updated

## Alert meaning

A RoleBinding or ClusterRoleBinding to the `cluster-admin` ClusterRole was created or updated. The binding can grant full cluster control and persistence.

## Triage

1. Identify the initiating user, service account, source IP, cluster, namespace, and timestamp.
2. Review the binding name, scope, role reference, and subjects.
3. Determine whether the binding matches an approved administrative or break-glass workflow.
4. Review the subject's recent activity before and after the binding.
5. Check for wildcard Roles, `escalate`, `bind`, or `impersonate` permissions.
6. Review other RBAC changes by the same identity.
7. Check for privileged API activity, secret access, or workload changes by the subject.

## Evidence

- `event_time`, `user`, `src_ip`, `action`, `resource_name`, `namespace`, and `response_status`
- `role_ref_kind`, `role_ref_name`, `binding_subjects`, `rbac_binding`, and `binding_cluster_admin`
- Request object with RoleBinding or ClusterRoleBinding details
- Subject activity after the binding
- Change ticket, break-glass record, or bootstrap reference
- Other RBAC and workload changes by the same identity

## Escalation

Escalate when:

- The binding is not tied to an approved workflow.
- The subject is a human user or service account that does not require cluster administration.
- The binding is cluster-wide.
- The subject performs privileged API calls, secret access, or workload changes afterward.
- The same identity made other RBAC or persistence changes.
- Anonymous or unauthenticated subjects are involved.

## Containment

- Remove the unauthorized binding.
- Revoke the subject's tokens and sessions.
- Review and revert related Role or ClusterRole changes.
- Review secrets, workloads, and nodes accessed by the subject.
- Preserve audit logs before deleting bindings or roles.
- Add an approval workflow for administrative bindings.
- Reset credentials if the initiating session is suspicious.

## False positives

- Approved cluster administration or break-glass binding creation.
- Platform automation that bootstraps cluster-admin access during installation.
- A documented migration or recovery task.
- A temporary binding used during an incident and removed afterward.

## Closure

Record the binding, subject, scope, approval reference, subsequent activity, containment, and allow-list decision. Allow-list a specific automation identity or workflow, not all cluster-admin bindings.

## References

- Kubernetes RBAC authorization
- Kubernetes audit logging
- MITRE ATT&CK T1098 — Account Manipulation
