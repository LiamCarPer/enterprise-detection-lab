# Telemetry Ingestion

`edl ingest` loads the sampled Entra ID, Windows endpoint, AWS CloudTrail, Microsoft 365, GitHub, Exchange Online message trace, Zeek, Suricata, and Kubernetes contracts into OpenSearch. The pipeline is deliberately small, but it treats ingestion as production software: validate first, normalize to a stable shape, classify each event, deduplicate deterministically, and make replay idempotent.

```text
telemetry/sources/*.yaml
        │
        ▼
sample dataset + SHA-256 check
        │
        ▼
preflight: schema, required fields, UTC timestamps, dedup key, classifier
        │
        ▼
canonical event + deterministic OpenSearch _id
        │
        ▼
bulk index into edl-events-<source>-YYYY.MM.DD
```

## Commands

```bash
make lab-up
make lab-bootstrap
make ingest-identity
make ingest-endpoint
make ingest-cloud
make ingest-saas
make ingest-network
make ingest-kubernetes
```

Or directly:

```bash
edl ingest identity
edl ingest identity --source entra-signin
edl ingest identity --dry-run
edl ingest identity --json
edl ingest endpoint
edl ingest endpoint --source sysmon
edl ingest endpoint --dry-run
edl ingest cloud
edl ingest cloud --dry-run
edl ingest saas
edl ingest saas --source exchange-message-trace
edl ingest saas --dry-run
edl ingest network
edl ingest network --dry-run
edl ingest kubernetes
edl ingest kubernetes --dry-run
```

`--dry-run` performs the full preflight and prints the target indices without contacting OpenSearch. `--source` accepts one source or a comma-separated list. `--no-refresh` skips the post-ingest count because OpenSearch cannot report an accurate count before the next refresh.

## Preflight

Ingestion fails before writing if any event violates the source contract:

- the sample path is missing or its SHA-256 does not match the contract;
- the dataset is not a non-empty JSON array;
- an event is not an object;
- a declared `required_fields` value is missing or empty;
- the event-time field is missing, invalid, or naive (no timezone);
- a normalizer is not registered for the source;
- the source contract has no `dedup_key` or `event_classes`;
- a classifier returns an event class that the contract does not declare.

The error names the source and, where possible, the dataset item. This is intentionally strict: a partially ingested dataset is worse than a failed ingest.

## Canonical event

Common fields:

| Field | Meaning |
|---|---|
| `@timestamp` | Event time in UTC; used by Dashboards and time-based queries. |
| `event_time` | Normalized event time. Separate from ingest time. |
| `ingest_time` | When the lab ingested the event. |
| `source` | Source contract ID, for example `entra-signin`. |
| `event_class` | Event class. Sources without a classifier use the first declared class; Sysmon and Windows Security classify per event. |
| `event_id` | Native event identifier when the source provides one. |
| `event_code` | Numeric provider event code for Windows and Sysmon. |
| `schema_version` | Source contract schema version. |
| `user` | User principal, initiating identity, or target account. |
| `src_ip` | Source IP when the source provides one. |
| `action` | Sign-in action, directory operation, cloud API name, or Windows event action. |
| `result` | Success or failure, using the source's vocabulary. |
| `dedup_key` | Declared key values used for the deterministic ID. |
| `dedup_origin` | `declared` when the contract key was complete; `hash` for the fallback. |
| `raw` | Original event. Mapped but not indexed. Synthetic data only in this lab. |

Entra sign-in additions: `app`, `auth_requirement`, `is_interactive`, `conditional_access_status`, `risk_level`, `session_id`, `risk_event_types`, `token_protection_status`, `token_binding_status`, `token_issued_at`, `long_lived_token`, `token_issuer_type`, `authentication_protocol`, `original_transfer_method`, `country`, `city`, `latitude`, `longitude`, and `device.os` / `device.browser` / `device.id`.

Entra audit additions: `app`, `resource.name` / `resource.type` / `resource.count`, `consent_type`, `scopes`, `scope_categories`, `sensitive_scope`, `offline_access`, `app_id`, `app_identity`, `app_owner_organization_id`, `approved_app`, `publisher_reputation`, `publisher_verified`, `redirect_uri_trusted`, `redirect_uri`, and `tenant_wide`.

`scope_categories` classifies mail, file, directory, and Teams scopes, and `sensitive_scope` is true when at least one category matches. `approved_app` is true only when the target application `appId` matches an entry in [`config/tenant.yaml`](../config/tenant.yaml) and any supplied redirect URI is on that entry's allowlist. `publisher_reputation` is read from the same configuration by application owner organization and falls back to `unknown`; it does not infer trust from publisher verification alone. `app_identity` is the lowercased target application display name. These fields are policy context for the lab and must be refreshed from a reviewed inventory and reputation feed in a real deployment.

Sysmon additions:

- `host`, `user`, and `event_code`
- `process.name`, `process.image`, `process.command_line`, `process.guid`, `process.id`, `process.parent_name`, `process.parent_image`, `process.parent_command_line`
- `network.source_ip`, `network.source_port`, `network.destination_ip`, `network.destination_port`, `network.protocol`
- `file.target_filename`
- `registry.target_object`, `registry.details`
- `dns.query_name`, `dns.query_results`
- `process_access.source_image`, `process_access.source_process`, `process_access.target_image`, `process_access.target_process`, `process_access.granted_access`, `process_access.call_trace`, `granted_access_mask`, `lsass_access`, and `credential_dump_access`

Windows Security additions:

- `host`, `user`, `event_code`, `action`, `result`, `src_ip`
- `logon_type`, `status`, `subject_user`, `service_name`, `service_image_path`, `service_type`, `start_type`, `service_account`, `service_path_suspicious`, and `task_name`

Sysmon `EventID` maps to `process_creation` (1), `network_connection` (3), `process_access` (10), `file_create` (11), `registry_set` (12–14), `dns_query` (22), or `other`. Windows Security maps authentication, account-management, and service-install event IDs, with `other` for unsampled events. `credential_dump_access` is true for LSASS process access with the `PROCESS_VM_READ` bit (`0x0010`) in the granted access mask. `service_path_suspicious` is true for service image paths under Temp, Users\Public, AppData, or a UNC path. The classification is part of the canonical event and is filterable in OpenSearch.

AWS CloudTrail additions:

- `user`, `identity_type`, `identity_arn`, `src_ip`, `user_agent`
- `action` (the API name), `service` (the event source), `account`, `region`
- `event_id` (the CloudTrail UUID), `result`, and `error_code`
- `role_name`, `trust_policy_parsed`, `trust_principal_accounts`, `trust_external_accounts`, `trust_wildcard`, `trust_external`, `trust_service_principals`, and `trust_federated_principals` for IAM role trust changes
- `function_name`, `function_runtime`, `function_role_arn`, `function_role_account`, `function_role_external`, `function_code_source`, `function_code_approved`, `function_code_s3_bucket`, `function_code_s3_key`, and `function_code_image_uri` for Lambda function changes
- `policy_arn`, `policy_name`, `policy_attachment_target`, `policy_document_parsed`, `policy_wildcard_action`, `policy_wildcard_resource`, `policy_admin_arn`, and `policy_broad_permissions` for IAM policy attachments
- `bucket_name`, `bucket_policy_parsed`, `bucket_public`, `public_access_block_disabled`, `s3_public_access`, and `s3_public_access_reasons` for S3 public-access changes

CloudTrail management events use the declared `management_event` class. For `CreateRole` and `UpdateAssumeRolePolicy`, the normalizer URL-decodes and parses `requestParameters.policyDocument`, then derives trust fields. AWS account principals are compared with `recipientAccountId`; wildcard AWS principals and external account principals set `trust_external`. Service and federated principals are recorded for triage but do not set `trust_external` by themselves. For Lambda `CreateFunction`, `UpdateFunctionCode`, and `UpdateFunctionConfiguration`, the normalizer extracts the function name, runtime, execution role, and code location. `function_role_external` is true when the execution role ARN belongs to an AWS account other than `recipientAccountId`. Lambda `function_code_approved` compares S3 buckets and image registries with [`config/cloud.yaml`](../config/cloud.yaml). For IAM `Attach*Policy` and `Put*Policy` operations, the normalizer extracts the policy ARN or name, the attachment target, and wildcard action or resource flags from inline policy documents. `policy_broad_permissions` is true for an attached `AdministratorAccess` policy or an inline policy that allows both wildcard actions and wildcard resources. For S3 `PutBucketAcl`, `PutBucketPolicy`, `DeletePublicAccessBlock`, and `PutPublicAccessBlock`, the normalizer records the bucket name and whether the change enables public ACLs, a public bucket policy, or a disabled public-access block. The raw request and response bodies remain available in `raw` but are not indexed, and malformed policy documents set `trust_policy_parsed: false` without crashing ingestion.

SaaS additions:

- Microsoft 365: `workload`, `record_type`, `object_id`, `rule_name`, `forward_to`, `forward_domain`, `forward_domains`, `forward_external`, `app_identity`, and `app_access`
- GitHub: `organization`, `repository`, `target_user`, `role` (from `permission`), `user_agent`, and `service=github`
- Exchange Online message trace: `message_trace_id`, `message_id`, `sender`, `recipient`, `recipients`, `recipient_domain`, `recipient_domains`, `external_recipient`, `subject`, `related_recipient`, `related_external`, `mailbox`, `trace_event`, `trace_action`, `trace_detail`, `delivery_status`, `directionality`, `size_bytes`, `from_ip`, `to_ip`, `client_ip`, `tenant_id`, `source_component`, `trace_reference`, `trace_index`, and `service=exchange`
- Microsoft Purview DLP: `policy_name`, `severity`, `status`, `recipient`, `delivery_recipient`, `content_scope`, `subject`, `message_id`, `workload`, `detection_method`, `dlp_action`, and `service=purview-dlp`
- ServiceNow approvals: `request_number`, `decision`, `mailbox`, `requested_by`, `approver`, `recipient`, `delivery_recipient`, `message_id`, `content_scope`, `expires_on`, `approver_role`, `authority`, `approval_group`, `renewal_of`, `subject`, and `service=servicenow-approval`

Microsoft 365 `app_identity` is populated for application activity operations such as `MailItemsAccessed`, `FileAccessed`, `FileDownloaded`, `MessageRead`, and `MessageSent` when `UserId` is not a user principal name. `app_access` is true when the event has an application identity. This is a display-name heuristic; a production pipeline should prefer an application ID from workload context when it is available.

Microsoft 365 event classes follow the operation and workload: mailbox permission grants map to `mailbox_permission`, `MailItemsAccessed` maps to `mail_access`, Exchange maps to `mailbox`, SharePoint/OneDrive to `sharepoint`, Teams to `teams`, and other workloads to `audit`. GitHub maps `git.*` actions to `git`, login actions to `authentication`, and other audit actions to `audit_log`. Exchange Online message trace maps the detail `Event` to `deliver`, `forward`, `redirect`, `send`, `receive`, `fail`, `defer`, `expand`, `transfer`, or `resolve`, with unknown events mapped to `other`; `result` is `success` for delivery-style events, `failure` for `FAIL`, and `pending` for `DEFER`.

Exchange Online detail events describe per-recipient transport actions. They are not summary reports: summary data aggregates delivery outcomes over a window and must not share the detail dedup key. Detail retention is shorter than summary retention, and event latency varies by transport component. Message trace `RecipientAddress` and `RelatedRecipientAddress` values are split on semicolons or commas when the export returns multiple addresses. Accepted domains in [`config/tenant.yaml`](../config/tenant.yaml) control `external_recipient`, `related_external`, and internal `mailbox` selection; those flags describe tenant policy context rather than internet reachability.

Network additions:

- Zeek: `network.*`, `dns.query_name`, `dns.query_type`, `dns.query_length`, `http.*`, `tls.*`, `flow_id`, `network_log`, `bytes_sent`, and `bytes_received`
- Suricata: `network.*`, `alert.signature`, `alert.category`, `alert.severity`, `dns.*`, `http.*`, `tls.*`, `flow_id`, `network_log`, and byte counts

Zeek uses `_path` for event classification, and Suricata uses `event_type`. Both sources accept ISO 8601 event times; Zeek also accepts epoch seconds.

Kubernetes additions:

- Kubernetes audit: `user`, `action`, `result`, `resource_name`, `namespace`, `pod`, `response_status`, `audit_stage`, `privileged`, `rbac_binding`, `role_ref_kind`, `role_ref_name`, `binding_subjects`, `binding_cluster_admin`, and `src_ip`
- Falco: `rule_name`, `priority`, `host`, `user`, `namespace`, `pod`, `container`, `src_ip`, and `process`

Kubernetes audit normalizes the API verb, object reference, response status, privileged-container flag, and RBAC binding context. `binding_cluster_admin` is true for a RoleBinding or ClusterRoleBinding whose `roleRef` is the `cluster-admin` ClusterRole. Falco normalizes runtime alert fields and container context from `output_fields`.

Microsoft 365 forwarding recipients are read from both `Parameters` and `OperationProperties`, including `New-InboxRule`, `Set-InboxRule`, and `UpdateInboxRules`. Domains listed in [`config/tenant.yaml`](../config/tenant.yaml) are treated as internal; `forward_external` is true when any recipient domain is outside that list. The tenant configuration is schema-validated before ingestion and during `edl validate`.

Exchange Online message trace supports detail events only. Summary reports aggregate delivery outcomes with different fields and retention windows, so they are not normalized as detail events.

The canonical fields are mapped in [`lab/bootstrap/opensearch/events-template.json`](../lab/bootstrap/opensearch/events-template.json). Unknown fields remain dynamically mapped; update the template when a field becomes part of the query contract.

## Time semantics

- Timestamps must include an offset or `Z`.
- Naive timestamps are rejected.
- Offsets are normalized to UTC.
- The daily index is chosen from the normalized event time, not the ingest time.
- Late and out-of-order events are accepted and land in the index for their event date.
- `ingest_time` is assigned by the lab at ingest and is not trusted from the source.

## Deduplication and replay

The OpenSearch document ID is:

```text
sha256(source_id + canonical JSON of the declared key values)
```

If any declared key value is missing, the fallback hashes the source ID and the full raw event. The fallback is deterministic but is a safety net, not a substitute for a complete contract.

Writes use the `index` bulk action. Replaying the same event overwrites the same document ID instead of creating a duplicate. The source contract's `dedup_key` is the primary control; the hash fallback prevents silent loss when a source violates its contract.

In-batch duplicates are collapsed before writing and reported as `duplicates`. The first occurrence wins when two events share a deterministic ID. Across replays, the document count stays stable and changed content for the same ID overwrites the prior document.

## Index layout

```text
edl-events-entra-signin-2026.11.01
edl-events-entra-audit-2026.11.01
edl-events-sysmon-2026.11.01
edl-events-windows-security-2026.11.01
edl-events-aws-cloudtrail-2026.11.01
edl-events-m365-audit-2026.11.25
edl-events-github-audit-2026.11.25
edl-events-exchange-message-trace-2026.11.01
edl-events-m365-dlp-2026.11.01
edl-events-servicenow-approval-2026.11.20
```

The `edl-events-*` index template applies one shard, zero replicas, UTC date fields, keyword fields for identity, endpoint, cloud, and SaaS pivots, and disabled indexing for `raw`.

## Result fields

| Field | Meaning |
|---|---|
| `read` | Events read from the dataset. |
| `unique` | Events after in-batch deduplication. |
| `duplicates` | Events collapsed by duplicate deterministic IDs. |
| `written` | Documents sent to OpenSearch. |
| `indices` | Target indices. |
| `counts` | Post-refresh document counts per index. Empty with `--no-refresh`. |
| `mode` | `dry-run` or `ingested`. |

## Failure behavior

- Preflight failures abort the affected source before any write.
- OpenSearch HTTP or bulk-item errors abort with the first rejected item.
- There is no cross-source transaction. If one source succeeds and a later source fails, the successful source remains ingested and is safe to replay.
- `--no-refresh` is faster but does not return document counts.

## Status

All twenty sampled sources move from `sampled` to `ingested` after a successful lab run. They move to `validated` only after replay and regression tests pass. The generated [telemetry matrix](telemetry-matrix.md) records the current status.

## Known gaps

- All contracted sources are normalized currently, including Kubernetes audit and Falco runtime alerts.
- The samples are small; they demonstrate contract and pipeline behavior, not volume.
- Sysmon field coverage depends on the Sysmon configuration; the sample covers process creation only.
- Windows Security advanced audit policy determines which events exist; the sample covers logon success and failure.
- CloudTrail data events, organization trails, and cross-account delivery are not sampled.
- There is no backpressure, retry queue, dead-letter store, or checkpointing.
- The bulk client retries nothing; a failed command is safe to rerun because writes are idempotent.
- `raw` is retained for triage. A production pipeline would apply redaction before storage.

## Additional sources

The v1.0 corpus adds six sources:

- Okta System Log: sign-in, MFA, token, and administrative events.
- Azure Activity: role assignment, PIM state, diagnostic settings, and administrative
  operations.
- GCP Audit Logs: IAM, service account key, logging sink, and data access events.
- AWS GuardDuty: findings and modeled detector suppression events.
- macOS endpoint: process execution, file access, launchd, TCC, and Gatekeeper events.
- AI agent runtime: sessions, tool calls, content trust, secret access, identity changes,
  and data transfers.

Each source follows the same contract, sample hash, normalization, classification, and
deduplication rules. AI agent telemetry does not collect prompt or completion text.
