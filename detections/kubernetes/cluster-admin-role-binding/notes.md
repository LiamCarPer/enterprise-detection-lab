# Detection Notes — DET-K8S-003

## Hypothesis

Creating or updating a RoleBinding or ClusterRoleBinding to the built-in `cluster-admin` ClusterRole can grant full cluster control and persistence. The binding is a direct privilege-escalation path and is high-signal when it is unexpected.

## Query design

The native query requires:

- `source = kubernetes-audit`
- `event_class = audit`
- `action` in `create`, `patch`, or `update`
- `resource_name` in `rolebindings` or `clusterrolebindings`
- `result = success`
- `binding_cluster_admin = true`

The Kubernetes audit normalizer extracts `roleRef.kind`, `roleRef.name`, and binding subjects from `requestObject`. It sets `rbac_binding` for RoleBinding and ClusterRoleBinding resources and `binding_cluster_admin` when the role reference is the `cluster-admin` ClusterRole.

The Sigma rule represents the RBAC binding operation. The cluster-admin decision is defined by the normalizer and native query.

## Tuning history

| Version | Change | Reason |
|---|---|---|
| 1.0.0 | Initial detection | Cover cluster-admin binding creation and updates |

## Test corpus

The package contains 15 synthetic events, five per fixture class:

- 5 positive events: ClusterRoleBinding and RoleBinding creation, update, and patch to cluster-admin for users, groups, and service accounts.
- 5 negative events: view and edit bindings, failed cluster-admin binding, pod creation, and deletion.
- 5 benign events: view and discovery bindings, service-account creation, and read-only binding operations.

## Known gaps

- Approved administrative or break-glass bindings require an allow-list or change reference.
- Other privilege-escalation paths, such as wildcard Roles, `escalate`, `bind`, and `impersonate` verbs, are not covered.
- The detection does not evaluate who can create bindings or whether the subject is expected.
- Aggregated API servers and custom resources are not modeled.
- The detection observes the binding, not what the subject did afterward.
- The Sigma representation does not execute the role-reference parsing.

## Next tuning step

Add wildcard Role and ClusterRole detection, `escalate`, `bind`, and `impersonate` verbs, and correlate cluster-admin bindings with subsequent privileged API activity.
