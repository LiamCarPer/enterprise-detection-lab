"""Normalize telemetry and ingest it into OpenSearch."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import httpx

from . import config
from .cloud import lambda_code_approved
from .errors import IngestError
from .telemetry import TelemetrySource, load_sources
from .tenant import accepted_mail_domains, approved_application, publisher_reputation
from .utils import read_json, sha256_file

Normalizer = Callable[[Mapping[str, Any]], dict[str, Any]]
Classifier = Callable[[Mapping[str, Any]], str]

IDENTITY_SOURCES: tuple[str, ...] = ("entra-signin", "entra-audit", "okta-system-log")
ENDPOINT_SOURCES: tuple[str, ...] = ("sysmon", "windows-security", "macos-endpoint")
CLOUD_SOURCES: tuple[str, ...] = (
    "aws-cloudtrail",
    "azure-activity",
    "gcp-audit",
    "aws-guardduty",
)
SAAS_SOURCES: tuple[str, ...] = (
    "m365-audit",
    "github-audit",
    "exchange-message-trace",
    "m365-dlp",
    "servicenow-approval",
)
NETWORK_SOURCES: tuple[str, ...] = ("zeek", "suricata")
KUBERNETES_SOURCES: tuple[str, ...] = ("kubernetes-audit", "falco")
AGENT_SOURCES: tuple[str, ...] = ("ai-agent-runtime",)
DOMAIN_SOURCES: dict[str, tuple[str, ...]] = {
    "identity": IDENTITY_SOURCES,
    "endpoint": ENDPOINT_SOURCES,
    "cloud": CLOUD_SOURCES,
    "saas": SAAS_SOURCES,
    "network": NETWORK_SOURCES,
    "kubernetes": KUBERNETES_SOURCES,
    "agent": AGENT_SOURCES,
}


SENSITIVE_SCOPE_CATEGORIES: dict[str, str] = {
    "mail.read": "mail",
    "mail.readbasic": "mail",
    "mail.readbasic.all": "mail",
    "mail.readwrite": "mail",
    "mail.readwrite.shared": "mail",
    "mail.send": "mail",
    "mail.send.shared": "mail",
    "mailboxsettings.read": "mail",
    "mailboxsettings.readwrite": "mail",
    "files.read": "files",
    "files.read.all": "files",
    "files.readwrite": "files",
    "files.readwrite.all": "files",
    "sites.read.all": "files",
    "sites.readwrite.all": "files",
    "sites.selected": "files",
    "directory.read.all": "directory",
    "directory.readwrite.all": "directory",
    "user.read.all": "directory",
    "user.readwrite.all": "directory",
    "group.read.all": "directory",
    "group.readwrite.all": "directory",
    "application.read.all": "directory",
    "application.readwrite.all": "directory",
    "directory.accessasuser.all": "directory",
    "rolemanagement.read.all": "directory",
    "rolemanagement.readwrite.directory": "directory",
    "channel.readbasic.all": "teams",
    "channelmessage.read.all": "teams",
    "channelmessage.send": "teams",
    "chat.read": "teams",
    "chat.read.all": "teams",
    "chat.readwrite.all": "teams",
    "team.readbasic.all": "teams",
    "teamsettings.read.all": "teams",
}

APP_ACCESS_OPERATIONS: frozenset[str] = frozenset(
    {
        "FileAccessed",
        "FileDeleted",
        "FileDownloaded",
        "FileModified",
        "FilePreviewed",
        "FileUploaded",
        "MailItemsAccessed",
        "ChatCreated",
        "MessageRead",
        "MessageSent",
        "TeamCreated",
    }
)


def _scope_categories(scopes: Sequence[str]) -> list[str]:
    """Return the sensitive data categories covered by consent scopes."""
    categories = {
        category
        for scope in scopes
        if (category := SENSITIVE_SCOPE_CATEGORIES.get(scope.rsplit("/", 1)[-1])) is not None
    }
    return sorted(categories)


def _m365_app_identity(user: Any, operation: str) -> str | None:
    """Return an application identity for app-only workload activity."""
    if operation in APP_ACCESS_OPERATIONS and isinstance(user, str) and user and "@" not in user:
        return user.lower()
    return None


@dataclass(frozen=True)
class CanonicalEvent:
    """One validated event ready to be written to OpenSearch."""

    source: str
    event_class: str
    event_time: datetime
    ingest_time: datetime
    document: dict[str, Any]
    dedup_id: str


@dataclass(frozen=True)
class IngestResult:
    """Outcome of one source ingest."""

    source: str
    dataset: Path
    read: int
    unique: int
    duplicates: int
    indices: tuple[str, ...]
    written: int
    counts: dict[str, int]
    dry_run: bool

    @property
    def mode(self) -> str:
        return "dry-run" if self.dry_run else "ingested"

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "dataset": str(self.dataset),
            "read": self.read,
            "unique": self.unique,
            "duplicates": self.duplicates,
            "indices": list(self.indices),
            "written": self.written,
            "counts": self.counts,
            "dry_run": self.dry_run,
            "mode": self.mode,
        }


def parse_timestamp(value: Any, *, source: str, field: str) -> datetime:
    """Parse an ISO 8601 timestamp or epoch seconds and normalize it to UTC."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(float(value), tz=UTC)
        except (OverflowError, OSError, ValueError) as exc:
            raise IngestError(f"{source}: invalid {field}: {value!r}") from exc
    if not isinstance(value, str) or not value:
        raise IngestError(f"{source}: {field} must be a non-empty ISO 8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise IngestError(f"{source}: invalid {field}: {value!r}") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise IngestError(f"{source}: naive {field} is not allowed: {value!r}")
    return parsed.astimezone(UTC)


def format_timestamp(value: datetime) -> str:
    """Render a timestamp as UTC ISO 8601 with a Z suffix."""
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _lookup(data: Mapping[str, Any], dotted: str) -> Any:
    if dotted in data:
        return data[dotted]
    current: Any = data
    for part in dotted.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    return current


def _present(value: Any) -> bool:
    return value is not None and value != "" and value != [] and value != {}


def _as_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _compact(values: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in values.items() if _present(value)}


def _meaningful(value: Any) -> Any:
    """Drop placeholders used by Windows event exports."""
    if value is None or value == "" or value == "-":
        return None
    return value


def _normalize_result(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower()
    if normalized in {"success", "succeeded", "true"}:
        return "success"
    if normalized in {"failure", "failed", "false"}:
        return "failure"
    return normalized or None


def _recipient_list(value: Any) -> list[str]:
    """Expand a recipient value into individual address strings."""
    if isinstance(value, str):
        return [part.strip() for part in value.replace(";", ",").split(",") if part.strip()]
    if isinstance(value, list):
        recipients: list[str] = []
        for item in value:
            recipients.extend(_recipient_list(item))
        return recipients
    if isinstance(value, Mapping):
        for key in ("Address", "EmailAddress", "Value"):
            if key in value:
                return _recipient_list(value[key])
    return []


def _recipient_domain(recipient: str) -> str | None:
    """Return the lowercased domain from one forwarding recipient."""
    candidate = recipient.strip()
    if "@" not in candidate:
        return None
    domain = candidate.rsplit("@", 1)[1].strip().rstrip(">").lower()
    return domain or None


def _m365_parameter_items(raw: Mapping[str, Any]) -> list[tuple[str, Any]]:
    """Return name/value pairs from Parameters and OperationProperties."""
    items: list[tuple[str, Any]] = []
    for key in ("Parameters", "OperationProperties"):
        values = raw.get(key)
        if isinstance(values, Mapping):
            for name, value in values.items():
                items.append((str(name), value))
        elif isinstance(values, list):
            for item in values:
                if not isinstance(item, Mapping):
                    continue
                name = item.get("Name")
                if isinstance(name, str):
                    items.append((name, item.get("Value")))
    return items


FORWARD_PARAMETER_NAMES = frozenset(
    {
        "ForwardTo",
        "RedirectTo",
        "ForwardAsAttachmentTo",
        "ForwardToRecipients",
        "RedirectToRecipients",
        "ForwardAsAttachmentToRecipients",
        "ForwardToRecipientsAction",
        "RedirectToRecipientsAction",
        "ForwardAsAttachmentToRecipientsAction",
    }
)


def _m365_forward_recipients(raw: Mapping[str, Any]) -> list[str]:
    """Collect every forwarding recipient from inbox-rule audit parameters."""
    recipients: list[str] = []
    for name, value in _m365_parameter_items(raw):
        if name not in FORWARD_PARAMETER_NAMES:
            continue
        for recipient in _recipient_list(value):
            if recipient not in recipients:
                recipients.append(recipient)
    return recipients


def _access_rights(value: Any) -> list[str]:
    """Expand an Exchange access-rights value into individual rights."""
    if isinstance(value, str):
        return [part.strip() for part in value.replace(";", ",").split(",") if part.strip()]
    if isinstance(value, list):
        rights: list[str] = []
        for item in value:
            rights.extend(_access_rights(item))
        return rights
    return []


def _m365_parameters(raw: Mapping[str, Any]) -> dict[str, Any]:
    return dict(_m365_parameter_items(raw))


def _basename(value: Any) -> str | None:
    """Return a lowercase executable basename for either path separator."""
    if not isinstance(value, str) or not value:
        return None
    return value.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _parse_access_mask(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        text = value.strip().lower()
        try:
            return int(text, 16) if text.startswith("0x") else int(text)
        except ValueError:
            return None
    return None


def _event_id(raw: Mapping[str, Any]) -> int | None:
    value = raw.get("EventID")
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return None
    return None


SYSMON_EVENT_CLASSES: dict[int, str] = {
    1: "process_creation",
    3: "network_connection",
    10: "process_access",
    11: "file_create",
    12: "registry_set",
    13: "registry_set",
    14: "registry_set",
    22: "dns_query",
}

WINDOWS_AUTHENTICATION_EVENT_IDS: frozenset[int] = frozenset(
    {4624, 4625, 4634, 4647, 4648, 4672, 4768, 4769, 4776}
)
WINDOWS_SERVICE_EVENT_IDS: frozenset[int] = frozenset({7045})
WINDOWS_ACCOUNT_MANAGEMENT_EVENT_IDS: frozenset[int] = frozenset(
    {
        4720,
        4722,
        4723,
        4724,
        4725,
        4726,
        4728,
        4732,
        4738,
        4740,
        4756,
        4767,
    }
)

WINDOWS_ACTIONS: dict[int, str] = {
    4624: "logon",
    4625: "logon_failure",
    4634: "logoff",
    4647: "user_initiated_logoff",
    4648: "explicit_credential_logon",
    4672: "special_privileges_assigned",
    4720: "user_created",
    4722: "user_enabled",
    4723: "password_change_attempt",
    4724: "password_reset",
    4725: "user_disabled",
    4726: "user_deleted",
    4728: "member_added_to_global_group",
    4732: "member_added_to_local_group",
    4738: "user_changed",
    4740: "user_locked",
    4756: "member_added_to_universal_group",
    4767: "user_unlocked",
    4768: "kerberos_tgt_requested",
    4769: "kerberos_service_ticket_requested",
    4776: "ntlm_authentication",
    7045: "service_installed",
}


def classify_sysmon(raw: Mapping[str, Any]) -> str:
    """Map a Sysmon EventID to a declared event class."""
    event_id = _event_id(raw)
    if event_id is None:
        return "other"
    return SYSMON_EVENT_CLASSES.get(event_id, "other")


def classify_windows_security(raw: Mapping[str, Any]) -> str:
    """Map a Windows Security EventID to a declared event class."""
    event_id = _event_id(raw)
    if event_id in WINDOWS_AUTHENTICATION_EVENT_IDS:
        return "authentication"
    if event_id in WINDOWS_ACCOUNT_MANAGEMENT_EVENT_IDS:
        return "account_management"
    if event_id in WINDOWS_SERVICE_EVENT_IDS:
        return "service_install"
    return "other"


def classify_m365_audit(raw: Mapping[str, Any]) -> str:
    """Map an M365 operation or workload to the declared event class."""
    operation = str(raw.get("Operation", ""))
    if operation in {
        "Add-MailboxPermission",
        "Add-MailboxFolderPermission",
        "Add-DistributionGroupMember",
        "Add-UnifiedGroupLinks",
        "Remove-MailboxPermission",
        "Remove-MailboxFolderPermission",
        "Remove-DistributionGroupMember",
        "Remove-UnifiedGroupLinks",
    }:
        return "mailbox_permission"
    if operation == "MailItemsAccessed":
        return "mail_access"
    workload = str(raw.get("Workload", "")).lower()
    if "exchange" in workload:
        return "mailbox"
    if "sharepoint" in workload or "onedrive" in workload:
        return "sharepoint"
    if "teams" in workload:
        return "teams"
    return "audit"


def classify_github_audit(raw: Mapping[str, Any]) -> str:
    """Map a GitHub audit action to the declared event class."""
    action = str(raw.get("action", ""))
    if action.startswith("git."):
        return "git"
    if action in {"user.login", "user.failed_login"}:
        return "authentication"
    return "audit_log"


EXCHANGE_MESSAGE_TRACE_EVENT_CLASSES: frozenset[str] = frozenset(
    {
        "deliver",
        "forward",
        "redirect",
        "send",
        "receive",
        "fail",
        "defer",
        "expand",
        "transfer",
        "resolve",
    }
)

EXCHANGE_MESSAGE_TRACE_SUCCESS_EVENTS: frozenset[str] = frozenset(
    {
        "deliver",
        "forward",
        "redirect",
        "send",
        "receive",
        "expand",
        "transfer",
        "resolve",
    }
)


def classify_exchange_message_trace(raw: Mapping[str, Any]) -> str:
    """Map an Exchange message trace Event to the declared event class."""
    event = raw.get("Event")
    normalized = event.strip().lower() if isinstance(event, str) else ""
    if normalized in EXCHANGE_MESSAGE_TRACE_EVENT_CLASSES:
        return normalized
    return "other"


def classify_zeek(raw: Mapping[str, Any]) -> str:
    """Map a Zeek log path to the declared event class."""
    path = str(raw.get("_path", "")).lower()
    if path in {"conn", "dns", "http", "ssl", "files"}:
        return path
    return "other"


def classify_suricata(raw: Mapping[str, Any]) -> str:
    """Map a Suricata EVE event type to the declared event class."""
    event_type = str(raw.get("event_type", "")).lower()
    if event_type in {"alert", "flow", "dns", "http", "tls"}:
        return event_type
    return "other"


def normalize_entra_signin(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map Entra sign-in fields to the canonical identity shape."""
    risk_events = raw.get("riskEventTypes") or raw.get("riskEventTypes_v2")
    risk_event_types: list[str] = []
    if isinstance(risk_events, list):
        risk_event_types = sorted(
            {str(event) for event in risk_events if isinstance(event, str) and event}
        )
    elif isinstance(risk_events, str):
        risk_event_types = sorted(
            {event.strip() for event in risk_events.replace(",", " ").split() if event.strip()}
        )

    token_protection_status = raw.get("tokenProtectionStatus")
    token_binding_status = raw.get("tokenBindingStatus")
    token_issued_at = raw.get("tokenIssuedAt")
    long_lived_token: bool | None = None
    if isinstance(token_issued_at, str) and token_issued_at:
        try:
            issued = parse_timestamp(token_issued_at, source="entra-signin", field="tokenIssuedAt")
            signed_in = parse_timestamp(
                raw.get("createdDateTime"), source="entra-signin", field="createdDateTime"
            )
            long_lived_token = (signed_in - issued).total_seconds() >= 86400
        except IngestError:
            long_lived_token = None
    token_issuer_type = raw.get("tokenIssuerType")
    authentication_protocol = raw.get("authenticationProtocol")
    original_transfer_method = raw.get("originalTransferMethod")

    location = raw.get("location")
    country: Any = None
    city: Any = None
    latitude: Any = None
    longitude: Any = None
    if isinstance(location, Mapping):
        country = location.get("countryOrRegion")
        city = location.get("city")
        coordinates = location.get("geoCoordinates")
        if isinstance(coordinates, Mapping):
            latitude = coordinates.get("latitude")
            longitude = coordinates.get("longitude")

    document: dict[str, Any] = {
        "action": "sign_in",
        "event_id": raw.get("id"),
        "tenant_id": raw.get("tenantId"),
        "user": raw.get("userPrincipalName"),
        "src_ip": raw.get("ipAddress"),
        "app": raw.get("appDisplayName"),
        "result": raw.get("status"),
        "auth_requirement": raw.get("authenticationRequirement"),
        "is_interactive": raw.get("isInteractive"),
        "conditional_access_status": raw.get("conditionalAccessStatus"),
        "risk_level": raw.get("riskLevelDuringSignIn"),
        "session_id": raw.get("sessionId"),
        "risk_event_types": risk_event_types,
        "token_protection_status": (
            token_protection_status.lower()
            if isinstance(token_protection_status, str)
            else token_protection_status
        ),
        "token_binding_status": (
            token_binding_status.lower()
            if isinstance(token_binding_status, str)
            else token_binding_status
        ),
        "token_issued_at": token_issued_at,
        "long_lived_token": long_lived_token,
        "token_issuer_type": (
            token_issuer_type.lower() if isinstance(token_issuer_type, str) else token_issuer_type
        ),
        "authentication_protocol": (
            authentication_protocol.lower()
            if isinstance(authentication_protocol, str)
            else authentication_protocol
        ),
        "original_transfer_method": (
            original_transfer_method.lower()
            if isinstance(original_transfer_method, str)
            else original_transfer_method
        ),
        "country": country,
        "city": city,
        "latitude": latitude,
        "longitude": longitude,
    }

    device = raw.get("deviceDetail")
    if isinstance(device, Mapping):
        detail = _compact(
            {
                "os": device.get("operatingSystem"),
                "browser": device.get("browser"),
                "id": device.get("deviceId"),
            }
        )
        if detail:
            document["device"] = detail
    return _compact(document)


def normalize_entra_audit(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map Entra audit fields to the canonical identity shape."""
    user: Any = None
    app: Any = None
    src_ip: Any = None

    initiated_by = raw.get("initiatedBy")
    if isinstance(initiated_by, Mapping):
        user_data = initiated_by.get("user")
        if isinstance(user_data, Mapping):
            user = user_data.get("userPrincipalName") or user_data.get("displayName")
            src_ip = user_data.get("ipAddress")
        app_data = initiated_by.get("app")
        if isinstance(app_data, Mapping):
            app = app_data.get("displayName")
            if user is None:
                user = app

    document: dict[str, Any] = {
        "action": raw.get("operationName"),
        "event_id": raw.get("id"),
        "tenant_id": raw.get("tenantId"),
        "user": user,
        "app": app,
        "src_ip": src_ip,
        "result": raw.get("result"),
    }

    targets = raw.get("targetResources")
    if isinstance(targets, list) and targets:
        first = targets[0]
        if isinstance(first, Mapping):
            resource = _compact(
                {
                    "name": first.get("displayName"),
                    "type": first.get("type"),
                }
            )
            resource["count"] = len(targets)
            document["resource"] = resource

            consent_type = first.get("consentType")
            app_id = first.get("appId")
            owner_organization_id = first.get("appOwnerOrganizationId")
            redirect_uri = first.get("redirectUri")
            approved = approved_application(
                app_id if isinstance(app_id, str) else None,
                redirect_uri if isinstance(redirect_uri, str) else None,
            )
            document["app_id"] = app_id
            document["approved_app"] = approved is not None
            document["publisher_reputation"] = publisher_reputation(
                owner_organization_id if isinstance(owner_organization_id, str) else None
            )
            document["consent_type"] = (
                consent_type.lower() if isinstance(consent_type, str) else consent_type
            )
            raw_scopes = first.get("scopes")
            scopes: list[str] = []
            if isinstance(raw_scopes, list):
                scopes = sorted(
                    {scope.lower() for scope in raw_scopes if isinstance(scope, str) and scope}
                )
            elif isinstance(raw_scopes, str):
                scopes = sorted(
                    {scope.lower() for scope in raw_scopes.replace(",", " ").split() if scope}
                )
            if scopes:
                document["scopes"] = scopes
                document["offline_access"] = "offline_access" in scopes
                categories = _scope_categories(scopes)
                if categories:
                    document["scope_categories"] = categories
                    document["sensitive_scope"] = True
            document["app_identity"] = (
                first["displayName"].lower()
                if isinstance(first.get("displayName"), str) and first["displayName"]
                else None
            )
            document["app_owner_organization_id"] = owner_organization_id
            document["publisher_verified"] = first.get("publisherVerified")
            document["redirect_uri_trusted"] = first.get("redirectUriTrusted")
            document["redirect_uri"] = redirect_uri
            document["tenant_wide"] = first.get("tenantWide")
    return _compact(document)


NORMALIZERS: dict[str, Normalizer] = {
    "entra-signin": normalize_entra_signin,
    "entra-audit": normalize_entra_audit,
}


def normalize_sysmon(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map Sysmon fields to the canonical endpoint shape."""
    document: dict[str, Any] = {
        "host": raw.get("Computer"),
        "user": raw.get("User"),
        "event_code": _event_id(raw),
    }

    process = _compact(
        {
            "name": _basename(raw.get("Image")),
            "image": raw.get("Image"),
            "command_line": raw.get("CommandLine"),
            "guid": raw.get("ProcessGuid"),
            "id": raw.get("ProcessId"),
            "parent_name": _basename(raw.get("ParentImage")),
            "parent_image": raw.get("ParentImage"),
            "parent_command_line": raw.get("ParentCommandLine"),
        }
    )
    if process:
        document["process"] = process

    target_image = raw.get("TargetImage")
    target_process = _basename(target_image)
    granted_access = _meaningful(raw.get("GrantedAccess"))
    process_access = _compact(
        {
            "source_image": raw.get("SourceImage"),
            "source_process": _basename(raw.get("SourceImage")),
            "target_image": target_image,
            "target_process": target_process,
            "granted_access": granted_access,
            "call_trace": raw.get("CallTrace"),
        }
    )
    if process_access:
        document["process_access"] = process_access
    mask = _parse_access_mask(granted_access)
    if mask is not None:
        document["granted_access_mask"] = mask
    if target_process == "lsass.exe":
        document["lsass_access"] = True
        document["credential_dump_access"] = mask is not None and bool(mask & 0x0010)

    network = _compact(
        {
            "source_ip": raw.get("SourceIp"),
            "source_port": raw.get("SourcePort"),
            "destination_ip": raw.get("DestinationIp"),
            "destination_port": raw.get("DestinationPort"),
            "protocol": raw.get("Protocol"),
        }
    )
    if network:
        document["network"] = network

    file_fields = _compact({"target_filename": raw.get("TargetFilename")})
    if file_fields:
        document["file"] = file_fields

    registry = _compact(
        {
            "target_object": raw.get("TargetObject"),
            "details": raw.get("Details"),
        }
    )
    if registry:
        document["registry"] = registry

    dns = _compact(
        {
            "query_name": raw.get("QueryName"),
            "query_results": raw.get("QueryResults"),
        }
    )
    if dns:
        document["dns"] = dns

    return _compact(document)


def normalize_windows_security(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map Windows Security fields to the canonical endpoint shape."""
    event_id = _event_id(raw)
    if event_id == 4624:
        result = "success"
    elif event_id == 4625:
        result = "failure"
    else:
        result = None

    service_image_path = _meaningful(raw.get("ImagePath"))
    service_path_suspicious: bool | None = None
    if isinstance(service_image_path, str):
        normalized_path = service_image_path.lower()
        service_path_suspicious = normalized_path.startswith("\\\\") or any(
            marker in normalized_path
            for marker in ("\\windows\\temp\\", "\\users\\public\\", "\\appdata\\", "\\temp\\")
        )

    document: dict[str, Any] = {
        "host": raw.get("Computer"),
        "user": _meaningful(raw.get("TargetUserName")),
        "event_code": event_id,
        "action": WINDOWS_ACTIONS.get(event_id) if event_id is not None else None,
        "result": result,
        "src_ip": _meaningful(raw.get("IpAddress")),
        "logon_type": raw.get("LogonType"),
        "status": _meaningful(raw.get("Status")),
        "subject_user": _meaningful(raw.get("SubjectUserName")),
        "service_name": _meaningful(raw.get("ServiceName")),
        "service_image_path": service_image_path,
        "service_type": _meaningful(raw.get("ServiceType")),
        "start_type": _meaningful(raw.get("StartType")),
        "service_account": _meaningful(raw.get("AccountName")),
        "service_path_suspicious": service_path_suspicious,
        "task_name": _meaningful(raw.get("TaskName")),
    }
    return _compact(document)


def _string_values(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def _aws_account_from_principal(value: str) -> str | None:
    if value.isdigit() and len(value) == 12:
        return value
    if value.startswith("arn:"):
        parts = value.split(":")
        if len(parts) >= 5 and parts[4]:
            return parts[4]
    return None


def _cloudtrail_trust(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Derive role-trust attributes from a CloudTrail request body."""
    if raw.get("eventName") not in {"CreateRole", "UpdateAssumeRolePolicy"}:
        return {}
    parameters = raw.get("requestParameters")
    if not isinstance(parameters, Mapping):
        return {}

    result: dict[str, Any] = {}
    role_name = parameters.get("roleName")
    if isinstance(role_name, str) and role_name:
        result["role_name"] = role_name

    policy_document = parameters.get("policyDocument")
    if policy_document is None:
        return result

    parsed: Any = None
    if isinstance(policy_document, Mapping):
        parsed = policy_document
    elif isinstance(policy_document, str):
        try:
            parsed = json.loads(unquote(policy_document))
        except (TypeError, ValueError):
            parsed = None
    if not isinstance(parsed, Mapping):
        result["trust_policy_parsed"] = False
        return result

    result["trust_policy_parsed"] = True
    statements = parsed.get("Statement")
    if isinstance(statements, Mapping):
        statements = [statements]
    if not isinstance(statements, list):
        statements = []

    principal_accounts: set[str] = set()
    service_principals: set[str] = set()
    federated_principals: set[str] = set()
    wildcard = False
    for statement in statements:
        if not isinstance(statement, Mapping) or statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal")
        if isinstance(principal, str):
            aws_values = [principal]
        elif isinstance(principal, Mapping):
            aws_values = _string_values(principal.get("AWS"))
            service_principals.update(_string_values(principal.get("Service")))
            federated_principals.update(_string_values(principal.get("Federated")))
        else:
            aws_values = []
        for value in aws_values:
            if value == "*":
                wildcard = True
                continue
            account = _aws_account_from_principal(value)
            if account is not None:
                principal_accounts.add(account)

    recipient = raw.get("recipientAccountId")
    external_accounts = sorted(
        account
        for account in principal_accounts
        if not isinstance(recipient, str) or account != recipient
    )
    result["trust_principal_accounts"] = sorted(principal_accounts)
    result["trust_external_accounts"] = external_accounts
    result["trust_wildcard"] = wildcard
    result["trust_external"] = wildcard or bool(external_accounts)
    if service_principals:
        result["trust_service_principals"] = sorted(service_principals)
    if federated_principals:
        result["trust_federated_principals"] = sorted(federated_principals)
    return result


def _cloudtrail_lambda(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Derive Lambda function attributes from a CloudTrail request body."""
    if raw.get("eventName") not in {
        "CreateFunction",
        "UpdateFunctionCode",
        "UpdateFunctionConfiguration",
    }:
        return {}
    parameters = raw.get("requestParameters")
    if not isinstance(parameters, Mapping):
        return {}

    code = parameters.get("code")
    if not isinstance(code, Mapping):
        code = parameters
    result = _compact(
        {
            "function_name": parameters.get("functionName"),
            "function_runtime": parameters.get("runtime"),
            "function_role_arn": parameters.get("role"),
            "function_code_s3_bucket": code.get("s3Bucket"),
            "function_code_s3_key": code.get("s3Key"),
            "function_code_image_uri": code.get("imageUri"),
        }
    )
    bucket = result.get("function_code_s3_bucket")
    image_uri = result.get("function_code_image_uri")
    if bucket or image_uri:
        result["function_code_source"] = "s3" if bucket else "image"
        result["function_code_approved"] = lambda_code_approved(
            bucket if isinstance(bucket, str) else None,
            image_uri if isinstance(image_uri, str) else None,
        )
    role = parameters.get("role")
    if isinstance(role, str) and role:
        account = _aws_account_from_principal(role)
        if account is not None:
            recipient = raw.get("recipientAccountId")
            result["function_role_account"] = account
            result["function_role_external"] = (
                not isinstance(recipient, str) or account != recipient
            )
    return result


def _policy_wildcards(statements: object) -> tuple[bool, bool]:
    """Return whether allow statements contain wildcard actions or resources."""
    if isinstance(statements, Mapping):
        statements = [statements]
    if not isinstance(statements, list):
        return False, False
    wildcard_action = False
    wildcard_resource = False
    for statement in statements:
        if not isinstance(statement, Mapping) or statement.get("Effect") != "Allow":
            continue
        if "*" in _string_values(statement.get("Action")):
            wildcard_action = True
        if "*" in _string_values(statement.get("Resource")):
            wildcard_resource = True
    return wildcard_action, wildcard_resource


def _parse_policy_document(value: Any) -> Mapping[str, Any] | None:
    if isinstance(value, Mapping):
        return value
    if not isinstance(value, str):
        return None
    try:
        parsed = json.loads(unquote(value))
    except (TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, Mapping) else None


def _cloudtrail_iam_policy(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Derive IAM policy attachment attributes from a CloudTrail request body."""
    if raw.get("eventName") not in {
        "AttachUserPolicy",
        "AttachRolePolicy",
        "AttachGroupPolicy",
        "PutUserPolicy",
        "PutRolePolicy",
        "PutGroupPolicy",
    }:
        return {}
    parameters = raw.get("requestParameters")
    if not isinstance(parameters, Mapping):
        return {}

    result = _compact(
        {
            "policy_arn": parameters.get("policyArn"),
            "policy_name": parameters.get("policyName"),
            "policy_attachment_target": (
                parameters.get("userName")
                or parameters.get("roleName")
                or parameters.get("groupName")
            ),
        }
    )
    policy_document = parameters.get("policyDocument")
    if policy_document is not None:
        parsed = _parse_policy_document(policy_document)
        if parsed is None:
            result["policy_document_parsed"] = False
        else:
            wildcard_action, wildcard_resource = _policy_wildcards(parsed.get("Statement"))
            result["policy_document_parsed"] = True
            result["policy_wildcard_action"] = wildcard_action
            result["policy_wildcard_resource"] = wildcard_resource
            result["policy_broad_permissions"] = wildcard_action and wildcard_resource
    policy_arn = result.get("policy_arn")
    if isinstance(policy_arn, str) and policy_arn.rsplit("/", 1)[-1] == "AdministratorAccess":
        result["policy_admin_arn"] = True
        result["policy_broad_permissions"] = True
    return result


PUBLIC_ACL_VALUES: frozenset[str] = frozenset(
    {"public-read", "public-read-write", "authenticated-read"}
)
PUBLIC_ACL_GROUPS: tuple[str, ...] = ("AllUsers", "AuthenticatedUsers")
PUBLIC_ACCESS_BLOCK_KEYS: tuple[str, ...] = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


def _s3_public_acl(value: Any) -> bool:
    if isinstance(value, str):
        normalized = value.lower()
        if normalized in PUBLIC_ACL_VALUES:
            return True
        return any(group.lower() in normalized for group in PUBLIC_ACL_GROUPS)
    if isinstance(value, Mapping):
        return any(_s3_public_acl(item) for item in value.values())
    if isinstance(value, list):
        return any(_s3_public_acl(item) for item in value)
    return False


def _s3_policy_public(document: Mapping[str, Any]) -> bool:
    statements = document.get("Statement")
    if isinstance(statements, Mapping):
        statements = [statements]
    if not isinstance(statements, list):
        return False
    for statement in statements:
        if not isinstance(statement, Mapping) or statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal")
        if principal == "*":
            return True
        if isinstance(principal, Mapping) and "*" in _string_values(principal.get("AWS")):
            return True
    return False


def _public_access_block_disabled(configuration: Any) -> bool:
    if not isinstance(configuration, Mapping):
        return False
    flags = [
        configuration.get(key, configuration.get(key[0].lower() + key[1:]))
        for key in PUBLIC_ACCESS_BLOCK_KEYS
    ]
    return any(flag is False for flag in flags)


def _cloudtrail_s3_public_access(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Derive S3 public-access attributes from a CloudTrail request body."""
    action = raw.get("eventName")
    if action not in {
        "PutBucketAcl",
        "PutBucketPolicy",
        "DeletePublicAccessBlock",
        "PutPublicAccessBlock",
    }:
        return {}
    parameters = raw.get("requestParameters")
    if not isinstance(parameters, Mapping):
        return {}

    result: dict[str, Any] = {}
    bucket = parameters.get("bucketName")
    if isinstance(bucket, str) and bucket:
        result["bucket_name"] = bucket

    reasons: set[str] = set()
    if action == "PutBucketAcl" and _s3_public_acl(
        parameters.get("accessControlPolicy") or parameters
    ):
        reasons.add("acl")
    if action == "PutBucketPolicy":
        document = _parse_policy_document(
            parameters.get("policy") or parameters.get("policyDocument")
        )
        if document is None:
            result["bucket_policy_parsed"] = False
        else:
            result["bucket_policy_parsed"] = True
            if _s3_policy_public(document):
                reasons.add("policy")
    if action == "DeletePublicAccessBlock":
        result["public_access_block_disabled"] = True
        reasons.add("public_access_block")
    elif action == "PutPublicAccessBlock":
        configuration = parameters.get("publicAccessBlockConfiguration") or parameters.get(
            "PublicAccessBlockConfiguration"
        )
        disabled = _public_access_block_disabled(configuration)
        result["public_access_block_disabled"] = disabled
        if disabled:
            reasons.add("public_access_block")

    result["bucket_public"] = bool({"acl", "policy"} & reasons)
    result["s3_public_access"] = bool(reasons)
    if reasons:
        result["s3_public_access_reasons"] = sorted(reasons)
    return result


def normalize_aws_cloudtrail(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map AWS CloudTrail fields to the canonical cloud shape."""
    identity = raw.get("userIdentity")
    identity_type: Any = None
    identity_arn: Any = None
    if isinstance(identity, Mapping):
        identity_type = identity.get("type")
        identity_arn = identity.get("arn") or identity.get("principalId")

    error_code = _meaningful(raw.get("errorCode"))
    document: dict[str, Any] = {
        "user": identity_arn,
        "src_ip": _meaningful(raw.get("sourceIPAddress")),
        "action": raw.get("eventName"),
        "result": "failure" if error_code else "success",
        "service": raw.get("eventSource"),
        "account": raw.get("recipientAccountId"),
        "region": raw.get("awsRegion"),
        "event_id": raw.get("eventID"),
        "identity_type": identity_type,
        "identity_arn": identity_arn,
        "error_code": error_code,
        "user_agent": _meaningful(raw.get("userAgent")),
    }
    document.update(_cloudtrail_trust(raw))
    document.update(_cloudtrail_lambda(raw))
    document.update(_cloudtrail_iam_policy(raw))
    document.update(_cloudtrail_s3_public_access(raw))
    return _compact(document)


def _int_value(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return None
    return None


def _sensitivity_label(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    normalized = value.strip().lower()
    if "highly confidential" in normalized or "secret" in normalized:
        return "high"
    if "confidential" in normalized or "internal" in normalized:
        return "medium"
    if "public" in normalized or "general" in normalized:
        return "low"
    return normalized


def normalize_m365_audit(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map Microsoft 365 unified audit fields to the canonical SaaS shape."""
    parameters = _m365_parameters(raw)
    record_type = raw.get("RecordType")
    recipients = _m365_forward_recipients(raw)
    domains = sorted(
        {domain for recipient in recipients if (domain := _recipient_domain(recipient)) is not None}
    )
    accepted = accepted_mail_domains()
    forward_external = any(domain not in accepted for domain in domains) if domains else None
    identity = _meaningful(parameters.get("Identity") or parameters.get("Mailbox"))
    folder = _meaningful(parameters.get("FolderName"))
    operation = str(raw.get("Operation", ""))
    user = raw.get("UserId")
    app_identity = _m365_app_identity(user, operation)
    group: Any = None
    group_member: Any = None
    mailbox = identity
    if operation in {"Add-DistributionGroupMember", "Add-UnifiedGroupLinks"}:
        group = identity
        group_member = _meaningful(parameters.get("Member") or parameters.get("Links"))
        mailbox = None
    elif isinstance(identity, str) and ":" in identity:
        mailbox_part, folder_part = identity.split(":", 1)
        mailbox = mailbox_part.strip() or identity
        if folder is None:
            folder = folder_part.strip().lstrip("\\/") or None
    if not mailbox and operation in {
        "MailItemsAccessed",
        "New-InboxRule",
        "Set-InboxRule",
        "UpdateInboxRules",
    }:
        object_id = _meaningful(raw.get("ObjectId"))
        if isinstance(object_id, str):
            mailbox_part, _, folder_part = object_id.partition("\\")
            mailbox = mailbox_part.strip() or None
            if folder is None and folder_part:
                folder = folder_part.strip() or None
    delegate = _meaningful(parameters.get("User") or parameters.get("Member"))
    self_delegation: bool | None = None
    if isinstance(delegate, str) and isinstance(user, str) and delegate and user:
        self_delegation = delegate.lower() == user.lower()
    document: dict[str, Any] = {
        "event_id": raw.get("Id"),
        "tenant_id": raw.get("TenantId") or raw.get("tenantId"),
        "user": user,
        "src_ip": _meaningful(raw.get("ClientIP")),
        "action": raw.get("Operation"),
        "result": _normalize_result(raw.get("ResultStatus")),
        "workload": raw.get("Workload"),
        "app_identity": app_identity,
        "app_access": app_identity is not None,
        "record_type": str(record_type) if record_type is not None else None,
        "object_id": raw.get("ObjectId"),
        "rule_name": _meaningful(parameters.get("Name")),
        "forward_to": recipients[0] if recipients else None,
        "forward_domain": _recipient_domain(recipients[0]) if recipients else None,
        "forward_domains": domains,
        "forward_external": forward_external,
        "delivery_recipient": recipients[0].lower() if recipients else None,
        "delivery_recipients": sorted({recipient.lower() for recipient in recipients}),
        "mailbox": mailbox,
        "folder": folder,
        "group": group,
        "group_member": group_member,
        "delegate": delegate,
        "self_delegation": self_delegation,
        "access_rights": _access_rights(parameters.get("AccessRights")),
        "sender": user,
        "data_sensitivity": _sensitivity_label(raw.get("SensitivityLabel")),
        "file_count": _int_value(raw.get("FileCount")),
    }
    return _compact(document)


def normalize_github_audit(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map GitHub organization audit fields to the canonical SaaS shape."""
    status = raw.get("status") or raw.get("result")
    role = raw.get("permission") or raw.get("role")
    document: dict[str, Any] = {
        "event_id": raw.get("id"),
        "user": raw.get("actor"),
        "src_ip": _meaningful(raw.get("actor_ip")),
        "action": raw.get("action"),
        "result": _normalize_result(status) or "success",
        "service": "github",
        "organization": raw.get("org"),
        "repository": raw.get("repo"),
        "target_user": raw.get("user"),
        "role": str(role).lower() if role is not None else None,
        "user_agent": _meaningful(raw.get("user_agent")),
    }
    return _compact(document)


def normalize_m365_dlp(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map a Purview DLP alert to the canonical SaaS shape."""
    status = raw.get("Status")
    severity = raw.get("Severity")
    message_id = raw.get("MessageId")
    recipient = raw.get("Recipient")
    content_scope = raw.get("ContentScope")
    document: dict[str, Any] = {
        "event_id": raw.get("AlertId"),
        "user": raw.get("User"),
        "action": raw.get("PolicyName"),
        "status": str(status).lower() if status is not None else None,
        "severity": str(severity).lower() if severity is not None else None,
        "policy_name": raw.get("PolicyName"),
        "recipient": recipient,
        "subject": raw.get("Subject"),
        "message_id": message_id.lower() if isinstance(message_id, str) else message_id,
        "workload": raw.get("Workload"),
        "detection_method": raw.get("DetectionMethod"),
        "dlp_action": raw.get("Action"),
        "delivery_recipient": recipient.lower() if isinstance(recipient, str) else recipient,
        "content_scope": (
            content_scope.lower() if isinstance(content_scope, str) else content_scope
        ),
        "service": "purview-dlp",
    }
    return _compact(document)


def normalize_servicenow_approval(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map a ServiceNow approval decision to the canonical SaaS shape."""
    mailbox = raw.get("requested_for")
    recipient = raw.get("recipient")
    message_id = raw.get("message_id")
    state = raw.get("state")
    approval = raw.get("approval")
    content_scope = raw.get("content_scope")
    expires_on = raw.get("expires_on")
    approver_role = raw.get("approver_role")
    authority = raw.get("authority")
    document: dict[str, Any] = {
        "event_id": raw.get("sys_id"),
        "request_number": raw.get("number"),
        "requested_by": raw.get("requested_by"),
        "approver": raw.get("approver"),
        "status": str(state).lower() if state is not None else None,
        "decision": str(approval).lower() if approval is not None else None,
        "mailbox": mailbox.lower() if isinstance(mailbox, str) else mailbox,
        "recipient": recipient,
        "delivery_recipient": recipient.lower() if isinstance(recipient, str) else recipient,
        "message_id": message_id.lower() if isinstance(message_id, str) else message_id,
        "content_scope": (
            content_scope.lower() if isinstance(content_scope, str) else content_scope
        ),
        "expires_on": expires_on,
        "approver_role": (
            approver_role.lower() if isinstance(approver_role, str) else approver_role
        ),
        "authority": authority.lower() if isinstance(authority, str) else authority,
        "approval_group": raw.get("approval_group"),
        "renewal_of": raw.get("renewal_of"),
        "subject": raw.get("short_description"),
        "service": "servicenow-approval",
    }
    return _compact(document)


def normalize_exchange_message_trace(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map Exchange Online message trace detail fields to the canonical SaaS shape."""
    accepted = accepted_mail_domains()
    recipients = _recipient_list(raw.get("RecipientAddress"))
    recipient_domains = sorted(
        {domain for recipient in recipients if (domain := _recipient_domain(recipient)) is not None}
    )
    related_recipients = _recipient_list(raw.get("RelatedRecipientAddress"))
    related_domains = sorted(
        {
            domain
            for recipient in related_recipients
            if (domain := _recipient_domain(recipient)) is not None
        }
    )
    external_recipient = (
        any(domain not in accepted for domain in recipient_domains) if recipient_domains else None
    )
    related_external = (
        any(domain not in accepted for domain in related_domains) if related_domains else None
    )
    internal_related = next(
        (
            recipient
            for recipient in related_recipients
            if (domain := _recipient_domain(recipient)) is not None and domain in accepted
        ),
        None,
    )
    internal_recipient = next(
        (
            recipient
            for recipient in recipients
            if (domain := _recipient_domain(recipient)) is not None and domain in accepted
        ),
        None,
    )
    external_targets = [
        recipient
        for recipient in [*recipients, *related_recipients]
        if (domain := _recipient_domain(recipient)) is not None and domain not in accepted
    ]
    delivery_candidates = [*external_targets, *recipients, *related_recipients]
    delivery_recipient = delivery_candidates[0] if delivery_candidates else None
    delivery_recipient = delivery_recipient.lower() if isinstance(delivery_recipient, str) else None
    event = raw.get("Event")
    normalized_event = event.strip().lower() if isinstance(event, str) else ""
    result: str | None = None
    if normalized_event in EXCHANGE_MESSAGE_TRACE_SUCCESS_EVENTS:
        result = "success"
    elif normalized_event == "fail":
        result = "failure"
    elif normalized_event == "defer":
        result = "pending"

    directionality = raw.get("Directionality")
    directionality = (
        directionality.strip().lower() if isinstance(directionality, str) else directionality
    )
    client_ip = raw.get("ClientIP") or raw.get("OriginalClientIP")
    message_id = raw.get("MessageId")

    document: dict[str, Any] = {
        "event_id": raw.get("MessageTraceId"),
        "message_trace_id": raw.get("MessageTraceId"),
        "message_id": message_id.lower() if isinstance(message_id, str) else message_id,
        "sender": raw.get("SenderAddress"),
        "recipient": recipients[0] if recipients else None,
        "recipients": recipients,
        "recipient_domains": recipient_domains,
        "recipient_domain": _recipient_domain(recipients[0]) if recipients else None,
        "external_recipient": external_recipient,
        "subject": raw.get("Subject"),
        "related_recipient": related_recipients[0] if related_recipients else None,
        "related_external": related_external,
        "mailbox": internal_related or internal_recipient,
        "action": raw.get("Event"),
        "trace_event": raw.get("Event"),
        "trace_action": raw.get("Action"),
        "trace_detail": raw.get("Detail"),
        "delivery_status": raw.get("Status"),
        "delivery_recipient": delivery_recipient,
        "delivery_recipients": sorted({recipient.lower() for recipient in external_targets}),
        "directionality": directionality,
        "result": result,
        "size_bytes": raw.get("Size"),
        "from_ip": raw.get("FromIP"),
        "to_ip": raw.get("ToIP"),
        "client_ip": client_ip,
        "tenant_id": raw.get("TenantId"),
        "source_component": raw.get("Source"),
        "trace_reference": raw.get("Reference"),
        "trace_index": raw.get("Index"),
        "service": "exchange",
    }
    return _compact(document)


def normalize_zeek(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map a Zeek log record to the canonical network shape."""
    network = _compact(
        {
            "source_ip": _lookup(raw, "id.orig_h"),
            "source_port": _lookup(raw, "id.orig_p"),
            "destination_ip": _lookup(raw, "id.resp_h"),
            "destination_port": _lookup(raw, "id.resp_p"),
            "protocol": raw.get("proto"),
            "app_protocol": raw.get("service"),
        }
    )
    dns_name = _meaningful(raw.get("query"))
    dns = _compact(
        {
            "query_name": dns_name,
            "query_type": raw.get("qtype_name"),
            "query_length": len(dns_name) if isinstance(dns_name, str) else None,
        }
    )
    http = _compact(
        {
            "host": raw.get("host"),
            "uri": raw.get("uri"),
            "method": raw.get("method"),
            "status": raw.get("status_code"),
            "user_agent": _meaningful(raw.get("user_agent")),
        }
    )
    tls = _compact(
        {
            "sni": raw.get("server_name"),
            "version": raw.get("version"),
            "cipher": raw.get("cipher"),
        }
    )
    document: dict[str, Any] = {
        "flow_id": raw.get("uid"),
        "network_log": raw.get("_path"),
        "bytes_sent": raw.get("orig_bytes"),
        "bytes_received": raw.get("resp_bytes"),
        "user_agent": _meaningful(raw.get("user_agent")),
    }
    if network:
        document["network"] = network
    if dns:
        document["dns"] = dns
    if http:
        document["http"] = http
    if tls:
        document["tls"] = tls
    return _compact(document)


def normalize_suricata(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map a Suricata EVE record to the canonical network shape."""
    network = _compact(
        {
            "source_ip": raw.get("src_ip"),
            "source_port": raw.get("src_port"),
            "destination_ip": raw.get("dest_ip"),
            "destination_port": raw.get("dest_port"),
            "protocol": raw.get("proto"),
            "app_protocol": raw.get("app_proto"),
        }
    )
    alert_raw = raw.get("alert")
    alert: dict[str, Any] = {}
    if isinstance(alert_raw, Mapping):
        alert = _compact(
            {
                "signature": alert_raw.get("signature"),
                "category": alert_raw.get("category"),
                "severity": alert_raw.get("severity"),
            }
        )
    dns_raw = raw.get("dns")
    dns: dict[str, Any] = {}
    if isinstance(dns_raw, Mapping):
        dns_name = _meaningful(dns_raw.get("rrname"))
        dns = _compact(
            {
                "query_name": dns_name,
                "query_type": dns_raw.get("rrtype"),
                "query_length": len(dns_name) if isinstance(dns_name, str) else None,
            }
        )
    http_raw = raw.get("http")
    http: dict[str, Any] = {}
    if isinstance(http_raw, Mapping):
        http = _compact(
            {
                "host": http_raw.get("hostname"),
                "uri": http_raw.get("url"),
                "method": http_raw.get("http_method"),
                "status": http_raw.get("status"),
                "user_agent": _meaningful(http_raw.get("http_user_agent")),
            }
        )
    tls_raw = raw.get("tls")
    tls: dict[str, Any] = {}
    if isinstance(tls_raw, Mapping):
        tls = _compact(
            {
                "sni": tls_raw.get("sni"),
                "version": tls_raw.get("version"),
            }
        )
    flow_raw = raw.get("flow")
    bytes_sent: Any = None
    bytes_received: Any = None
    if isinstance(flow_raw, Mapping):
        bytes_sent = flow_raw.get("bytes_toserver")
        bytes_received = flow_raw.get("bytes_toclient")

    document: dict[str, Any] = {
        "flow_id": raw.get("flow_id"),
        "network_log": raw.get("event_type"),
        "bytes_sent": bytes_sent,
        "bytes_received": bytes_received,
        "user_agent": http.get("user_agent"),
    }
    if network:
        document["network"] = network
    if alert:
        document["alert"] = alert
    if dns:
        document["dns"] = dns
    if http:
        document["http"] = http
    if tls:
        document["tls"] = tls
    return _compact(document)


def _pod_is_privileged(request_object: Any) -> bool | None:
    if not isinstance(request_object, Mapping) or request_object.get("kind") != "Pod":
        return None
    spec = request_object.get("spec")
    if not isinstance(spec, Mapping):
        return None
    containers: list[Any] = []
    for key in ("containers", "initContainers"):
        value = spec.get(key)
        if isinstance(value, list):
            containers.extend(value)
    if not containers:
        return None
    for container in containers:
        if not isinstance(container, Mapping):
            continue
        security = container.get("securityContext")
        if isinstance(security, Mapping) and security.get("privileged") is True:
            return True
    return False


def normalize_kubernetes_audit(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map a Kubernetes audit record to the canonical Kubernetes shape."""
    user = raw.get("user")
    username: Any = user.get("username") if isinstance(user, Mapping) else None

    object_ref = raw.get("objectRef")
    resource: Any = None
    namespace: Any = None
    name: Any = None
    if isinstance(object_ref, Mapping):
        resource = object_ref.get("resource")
        namespace = object_ref.get("namespace")
        name = object_ref.get("name")

    response = raw.get("responseStatus")
    code: Any = response.get("code") if isinstance(response, Mapping) else None

    source_ips = raw.get("sourceIPs")
    source_ip: Any = source_ips[0] if isinstance(source_ips, list) and source_ips else None

    result: str | None = None
    if isinstance(code, int) and not isinstance(code, bool):
        result = "success" if code < 400 else "failure"

    request_object = raw.get("requestObject")
    role_ref = request_object.get("roleRef") if isinstance(request_object, Mapping) else None
    role_ref_kind: Any = None
    role_ref_name: Any = None
    subjects: list[str] = []
    if isinstance(role_ref, Mapping):
        role_ref_kind = role_ref.get("kind")
        role_ref_name = role_ref.get("name")
    if isinstance(request_object, Mapping):
        raw_subjects = request_object.get("subjects")
        if isinstance(raw_subjects, list):
            for subject in raw_subjects:
                if not isinstance(subject, Mapping):
                    continue
                kind = subject.get("kind")
                subject_name = subject.get("name")
                if isinstance(kind, str) and isinstance(subject_name, str):
                    subjects.append(f"{kind}:{subject_name}")

    rbac_binding = resource in {"rolebindings", "clusterrolebindings"}
    document: dict[str, Any] = {
        "event_id": raw.get("auditID"),
        "user": username,
        "src_ip": source_ip,
        "action": raw.get("verb"),
        "result": result,
        "resource_name": resource,
        "namespace": namespace,
        "pod": name if resource == "pods" else None,
        "audit_stage": raw.get("stage"),
        "response_status": code,
        "privileged": _pod_is_privileged(request_object),
        "rbac_binding": rbac_binding,
        "role_ref_kind": role_ref_kind,
        "role_ref_name": role_ref_name,
        "binding_subjects": sorted(subjects),
        "binding_cluster_admin": (
            rbac_binding and role_ref_kind == "ClusterRole" and role_ref_name == "cluster-admin"
        ),
    }
    return _compact(document)


def normalize_falco(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map a Falco runtime alert to the canonical Kubernetes shape."""
    fields = raw.get("output_fields")
    output: Mapping[str, Any] = fields if isinstance(fields, Mapping) else {}
    process = _compact(
        {
            "name": output.get("proc.name"),
            "command_line": output.get("proc.cmdline"),
        }
    )
    document: dict[str, Any] = {
        "event_id": raw.get("uuid"),
        "rule_name": raw.get("rule"),
        "priority": raw.get("priority"),
        "host": output.get("hostname"),
        "user": output.get("user.name"),
        "src_ip": output.get("fd.sip"),
        "namespace": output.get("k8s.ns.name"),
        "pod": output.get("k8s.pod.name"),
        "container": output.get("container.name"),
    }
    if process:
        document["process"] = process
    return _compact(document)


def _json_object(value: Any) -> Mapping[str, Any] | None:
    if isinstance(value, Mapping):
        return value
    if isinstance(value, str) and value:
        try:
            parsed = json.loads(unquote(value))
        except (TypeError, ValueError):
            return None
        return parsed if isinstance(parsed, Mapping) else None
    return None


def classify_okta_system_log(raw: Mapping[str, Any]) -> str:
    """Map an Okta System Log event type to the declared event class."""
    event_type = str(raw.get("eventType", "")).lower()
    if event_type.startswith(("user.session", "user.authentication")):
        return "sign_in"
    if event_type.startswith("user.mfa"):
        return "mfa"
    if "api_token" in event_type or event_type.startswith(("system.api_token", "user.api_token")):
        return "token"
    if event_type.startswith(("user.account", "group.", "application.", "policy.")):
        return "admin"
    return "other"


def normalize_okta_system_log(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map an Okta System Log event to the canonical identity shape."""
    actor = raw.get("actor")
    client = raw.get("client")
    device = raw.get("device")
    outcome = raw.get("outcome")
    targets = raw.get("target")
    target = targets[0] if isinstance(targets, list) and targets else None
    auth_context = raw.get("authenticationContext")
    debug = raw.get("debugContext")
    debug_data = debug.get("debugData") if isinstance(debug, Mapping) else None

    user = actor.get("alternateId") if isinstance(actor, Mapping) else None
    src_ip = client.get("ipAddress") if isinstance(client, Mapping) else None
    user_agent = client.get("userAgent") if isinstance(client, Mapping) else None
    device_os = None
    device_browser = None
    device_id = None
    device_managed = None
    if isinstance(device, Mapping):
        device_os = device.get("os_platform")
        device_id = device.get("id")
        device_managed = device.get("managed")
    if isinstance(user_agent, Mapping):
        device_os = device_os or user_agent.get("os")
        device_browser = user_agent.get("browser")

    result = outcome.get("result") if isinstance(outcome, Mapping) else None
    target_user = target.get("alternateId") if isinstance(target, Mapping) else None
    target_type = target.get("type") if isinstance(target, Mapping) else None
    credential_type = (
        auth_context.get("credentialType") if isinstance(auth_context, Mapping) else None
    )
    session_id = debug_data.get("sessionId") if isinstance(debug_data, Mapping) else None

    document: dict[str, Any] = {
        "event_id": raw.get("uuid"),
        "user": user,
        "src_ip": src_ip,
        "action": raw.get("eventType"),
        "result": str(result).lower() if result is not None else None,
        "severity": str(raw.get("severity")).lower() if raw.get("severity") else None,
        "display_message": raw.get("displayMessage"),
        "target_user": target_user,
        "target_type": target_type,
        "credential_type": credential_type,
        "session_id": session_id,
        "device": _compact(
            {
                "os": device_os,
                "browser": device_browser,
                "id": device_id,
                "managed": device_managed,
            }
        ),
    }
    return _compact(document)


def classify_azure_activity(raw: Mapping[str, Any]) -> str:
    """Map an Azure Activity operation to the declared event class."""
    operation = str(raw.get("operationName", "")).lower()
    category = str(raw.get("category", "")).lower()
    if "roleassignments" in operation or "pim" in operation:
        return "role_assignment"
    if "diagnosticsettings" in operation:
        return "diagnostic_setting"
    if category == "administrative":
        return "administrative"
    if category == "policy":
        return "policy"
    if category == "security":
        return "security"
    return "other"


def normalize_azure_activity(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map an Azure Activity log record to the canonical cloud shape."""
    properties = _as_mapping(raw.get("properties"))
    request_body = _json_object(properties.get("requestbody") or properties.get("requestBody"))
    properties_map = request_body.get("properties") if request_body else None
    role_definition = None
    scope = None
    principal = None
    assignment_type = None
    if isinstance(properties_map, Mapping):
        role_definition = properties_map.get("roleDefinitionId")
        scope = properties_map.get("scope")
        principal = properties_map.get("principalId")
        assignment_type = properties_map.get("roleAssignmentType") or properties_map.get(
            "assignmentType"
        )
    if assignment_type is None and isinstance(request_body, Mapping):
        assignment_type = request_body.get("roleAssignmentType")
    normalized_assignment = str(assignment_type).lower() if assignment_type is not None else None
    result = raw.get("resultType")
    resource_id = raw.get("resourceId")
    project = raw.get("subscriptionId")
    document: dict[str, Any] = {
        "event_id": raw.get("id"),
        "user": raw.get("caller"),
        "src_ip": raw.get("callerIpAddress"),
        "action": raw.get("operationName"),
        "result": str(result).lower() if result is not None else None,
        "service": "azure-activity",
        "category": raw.get("category"),
        "resource_id": resource_id,
        "tenant_id": raw.get("tenantId"),
        "subscription_id": project,
        "resource_name": (
            str(resource_id).rsplit("/", 1)[-1] if isinstance(resource_id, str) else None
        ),
        "status_code": properties.get("statusCode") if isinstance(properties, Mapping) else None,
        "role_definition_id": role_definition,
        "role_assignment_scope": scope,
        "role_assignment_principal": principal,
        "role_assignment_type": normalized_assignment,
        "pim_eligible": normalized_assignment == "eligible",
        "user_agent": properties.get("userAgent") if isinstance(properties, Mapping) else None,
    }
    return _compact(document)


def classify_gcp_audit(raw: Mapping[str, Any]) -> str:
    """Map a GCP audit log record to the declared event class."""
    log_name = str(raw.get("logName", "")).lower()
    payload = raw.get("protoPayload")
    method = str(payload.get("methodName", "")).lower() if isinstance(payload, Mapping) else ""
    if "data_access" in log_name:
        return "data_access"
    if "system_event" in log_name:
        return "system_event"
    if any(token in method for token in ("create", "delete", "update", "setiampolicy")):
        return "admin_activity"
    return "other"


def normalize_gcp_audit(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map a GCP Cloud Audit Log record to the canonical cloud shape."""
    payload = _as_mapping(raw.get("protoPayload"))
    auth = _as_mapping(payload.get("authenticationInfo"))
    metadata = _as_mapping(payload.get("requestMetadata"))
    status = _as_mapping(payload.get("status"))
    authorization = payload.get("authorizationInfo")
    permission = None
    if isinstance(authorization, list) and authorization:
        first = authorization[0]
        if isinstance(first, Mapping):
            permission = first.get("permission")
    method = payload.get("methodName")
    resource = payload.get("resourceName")
    service = payload.get("serviceName")
    code = status.get("code")
    result = "success" if code in (None, 0) else "failure"
    request = _as_mapping(payload.get("request"))
    service_account = request.get("name") if isinstance(request, Mapping) else None
    if service_account is None and isinstance(resource, str) and "serviceAccounts/" in resource:
        service_account = resource.rsplit("/", 1)[-1]
    document: dict[str, Any] = {
        "event_id": raw.get("insertId"),
        "user": auth.get("principalEmail"),
        "src_ip": metadata.get("callerIp"),
        "user_agent": metadata.get("callerSuppliedUserAgent"),
        "action": method,
        "result": result,
        "status_code": code,
        "service": service,
        "resource_name": resource,
        "project": (
            payload.get("resourceName", "").split("/")[1]
            if isinstance(payload.get("resourceName"), str)
            and payload.get("resourceName", "").startswith("projects/")
            else None
        ),
        "permission": permission,
        "service_account": service_account,
        "severity": str(raw.get("severity")).lower() if raw.get("severity") else None,
        "log_name": raw.get("logName"),
    }
    return _compact(document)


def classify_aws_guardduty(raw: Mapping[str, Any]) -> str:
    """Map a GuardDuty record to the declared event class."""
    if raw.get("eventType") == "detector_change":
        return "detector_change"
    return "finding"


def normalize_aws_guardduty(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map an AWS GuardDuty finding or detector change to the canonical cloud shape."""
    resource = _as_mapping(raw.get("resource"))
    service = _as_mapping(raw.get("service"))
    action = _as_mapping(service.get("action"))
    api_action = _as_mapping(action.get("awsApiCallAction"))
    remote = _as_mapping(api_action.get("remoteIpDetails"))
    access_key = _as_mapping(resource.get("accessKeyDetails"))
    severity = raw.get("severity")
    severity_value = float(severity) if isinstance(severity, (int, float)) else None
    if severity_value is None:
        severity_label = None
    elif severity_value >= 9:
        severity_label = "critical"
    elif severity_value >= 7:
        severity_label = "high"
    elif severity_value >= 4:
        severity_label = "medium"
    else:
        severity_label = "low"
    event_type = str(raw.get("eventType", "finding"))
    document: dict[str, Any] = {
        "event_id": raw.get("id"),
        "user": access_key.get("userName") or raw.get("user"),
        "src_ip": remote.get("ipAddressV4") or raw.get("src_ip"),
        "action": event_type if event_type == "detector_change" else raw.get("type"),
        "result": "observed",
        "service": "guardduty",
        "account": raw.get("accountId"),
        "region": raw.get("region"),
        "severity_score": severity_value,
        "severity_label": severity_label,
        "finding_type": raw.get("type"),
        "title": raw.get("title"),
        "description": raw.get("description"),
        "resource_type": resource.get("resourceType"),
        "detector_id": service.get("detectorId") or raw.get("detectorId"),
        "finding_archived": service.get("archived"),
        "finding_count": service.get("count"),
        "detector_suppressed": raw.get("suppressed"),
        "suppression_rule": raw.get("suppression_rule"),
        "finding_created_at": raw.get("createdAt"),
        "finding_updated_at": raw.get("updatedAt"),
        "user_agent": raw.get("user_agent"),
    }
    return _compact(document)


MACOS_EVENT_CLASSES: dict[str, str] = {
    "process_exec": "process_exec",
    "file_open": "file_access",
    "launchd_load": "persistence",
    "tcc_modify": "tcc",
    "gatekeeper_event": "gatekeeper",
}


def classify_macos_endpoint(raw: Mapping[str, Any]) -> str:
    """Map a macOS endpoint event to the declared event class."""
    return MACOS_EVENT_CLASSES.get(str(raw.get("event_type", "")), "other")


def normalize_macos_endpoint(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map macOS EndpointSecurity-style telemetry to the canonical endpoint shape."""
    process_raw = _as_mapping(raw.get("process"))
    file_raw = _as_mapping(raw.get("file"))
    launchd_raw = _as_mapping(raw.get("launchd"))
    tcc_raw = _as_mapping(raw.get("tcc"))
    gatekeeper_raw = _as_mapping(raw.get("gatekeeper"))
    session_raw = _as_mapping(raw.get("session"))
    document: dict[str, Any] = {
        "event_id": raw.get("event_id"),
        "host": raw.get("host"),
        "user": raw.get("user"),
        "action": raw.get("event_type"),
        "result": raw.get("result"),
        "browser": session_raw.get("browser"),
        "session_id": session_raw.get("id"),
        "process": _compact(
            {
                "name": process_raw.get("name"),
                "path": process_raw.get("path"),
                "command_line": process_raw.get("command_line"),
                "parent_path": process_raw.get("parent_path"),
                "parent_name": _basename(process_raw.get("parent_path")),
                "pid": process_raw.get("pid"),
                "guid": process_raw.get("guid"),
                "start_time": process_raw.get("start_time"),
                "parent_guid": process_raw.get("parent_guid"),
                "executable_digest": process_raw.get("executable_digest"),
                "code_signed": process_raw.get("code_signed"),
                "team_id": process_raw.get("team_id"),
            }
        ),
        "file": _compact(
            {
                "path": file_raw.get("path"),
                "operation": file_raw.get("operation"),
                "sensitive": file_raw.get("sensitive"),
            }
        ),
        "launchd": _compact(
            {
                "label": launchd_raw.get("label"),
                "path": launchd_raw.get("path"),
                "program": launchd_raw.get("program"),
            }
        ),
        "tcc": _compact(
            {
                "service": tcc_raw.get("service"),
                "client": tcc_raw.get("client"),
                "auth_value": tcc_raw.get("auth_value"),
            }
        ),
        "gatekeeper": _compact(
            {
                "assessment": gatekeeper_raw.get("assessment"),
                "reason": gatekeeper_raw.get("reason"),
            }
        ),
    }
    return _compact(document)


AI_EVENT_CLASSES: dict[str, str] = {
    "agent_session_start": "session",
    "tool_invocation": "tool_invocation",
    "content_ingest": "content_ingest",
    "secret_access": "secret_access",
    "identity_change": "identity_change",
    "data_transfer": "data_transfer",
    "mcp_registration": "mcp_registration",
}


def classify_ai_agent_runtime(raw: Mapping[str, Any]) -> str:
    """Map an AI agent runtime event to the declared event class."""
    return AI_EVENT_CLASSES.get(str(raw.get("event_type", "")), "other")


def normalize_ai_agent_runtime(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Map AI agent runtime telemetry to the canonical agent shape."""
    agent = _as_mapping(raw.get("agent"))
    identity = _as_mapping(raw.get("identity"))
    session = _as_mapping(raw.get("session"))
    tool = _as_mapping(raw.get("tool"))
    content = _as_mapping(raw.get("content"))
    data = _as_mapping(raw.get("data"))
    destination = _as_mapping(raw.get("destination"))
    secret = _as_mapping(raw.get("secret"))
    mcp = _as_mapping(raw.get("mcp"))
    document: dict[str, Any] = {
        "event_id": raw.get("event_id"),
        "user": identity.get("principal") or agent.get("id"),
        "src_ip": raw.get("src_ip"),
        "action": raw.get("action") or raw.get("event_type"),
        "result": raw.get("result"),
        "service": "ai-agent-runtime",
        "agent_id": agent.get("id"),
        "agent_name": agent.get("name"),
        "agent_owner": agent.get("owner"),
        "agent_version": agent.get("version"),
        "agent_approved": agent.get("approved"),
        "agent_identity": identity.get("principal"),
        "agent_identity_type": identity.get("type"),
        "agent_roles": identity.get("roles"),
        "privilege_change": identity.get("privilege_change"),
        "session_id": session.get("id"),
        "host": session.get("host"),
        "environment": session.get("environment"),
        "tool_name": tool.get("name"),
        "tool_source": tool.get("source"),
        "tool_trusted": tool.get("trusted"),
        "tool_schema_hash": tool.get("schema_hash"),
        "tool_description_changed": tool.get("description_changed"),
        "content_source": content.get("source"),
        "content_trusted": content.get("trusted"),
        "content_classification": content.get("classification"),
        "data_source": data.get("source"),
        "data_sensitivity": data.get("sensitivity"),
        "data_record_count": data.get("record_count"),
        "data_bytes": data.get("bytes"),
        "destination": destination.get("domain"),
        "destination_type": destination.get("type"),
        "destination_external": destination.get("external"),
        "secret_name": secret.get("name"),
        "secret_allowlisted": secret.get("allowlisted"),
        "mcp_server": mcp.get("server"),
        "mcp_trusted": mcp.get("trusted"),
        "mcp_new": mcp.get("new"),
        "command": raw.get("command"),
        "bytes_out": raw.get("bytes_out"),
    }
    return _compact(document)


def normalize_authority_event(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Preserve an independently produced authority-lab event.

    The authority sources use a flat contract so each producer can emit only the
    facts it is positioned to observe. Credential material is never accepted.
    """
    return {
        key: value
        for key, value in raw.items()
        if key not in {"event_class", "credential_secret", "secret_value"}
    }


def classify_authority_event(raw: Mapping[str, Any]) -> str:
    return str(raw.get("event_class", ""))


NORMALIZERS.update(
    {
        "sysmon": normalize_sysmon,
        "windows-security": normalize_windows_security,
        "aws-cloudtrail": normalize_aws_cloudtrail,
        "m365-audit": normalize_m365_audit,
        "github-audit": normalize_github_audit,
        "exchange-message-trace": normalize_exchange_message_trace,
        "m365-dlp": normalize_m365_dlp,
        "servicenow-approval": normalize_servicenow_approval,
        "zeek": normalize_zeek,
        "suricata": normalize_suricata,
        "kubernetes-audit": normalize_kubernetes_audit,
        "falco": normalize_falco,
        "okta-system-log": normalize_okta_system_log,
        "azure-activity": normalize_azure_activity,
        "gcp-audit": normalize_gcp_audit,
        "aws-guardduty": normalize_aws_guardduty,
        "macos-endpoint": normalize_macos_endpoint,
        "ai-agent-runtime": normalize_ai_agent_runtime,
        "agent-identity": normalize_authority_event,
        "agent-tool-gateway": normalize_authority_event,
        "agent-policy": normalize_authority_event,
        "agent-resource": normalize_authority_event,
        "agent-egress": normalize_authority_event,
    }
)

CLASSIFIERS: dict[str, Classifier] = {
    "sysmon": classify_sysmon,
    "windows-security": classify_windows_security,
    "m365-audit": classify_m365_audit,
    "github-audit": classify_github_audit,
    "exchange-message-trace": classify_exchange_message_trace,
    "zeek": classify_zeek,
    "suricata": classify_suricata,
    "okta-system-log": classify_okta_system_log,
    "azure-activity": classify_azure_activity,
    "gcp-audit": classify_gcp_audit,
    "aws-guardduty": classify_aws_guardduty,
    "macos-endpoint": classify_macos_endpoint,
    "ai-agent-runtime": classify_ai_agent_runtime,
    "agent-identity": classify_authority_event,
    "agent-tool-gateway": classify_authority_event,
    "agent-policy": classify_authority_event,
    "agent-resource": classify_authority_event,
    "agent-egress": classify_authority_event,
}


def _required_fields(source: TelemetrySource) -> list[str]:
    values = source.data.get("required_fields")
    if not isinstance(values, list):
        return []
    return [str(value) for value in values]


def dedup_fingerprint(
    source_id: str,
    key_names: Sequence[str],
    raw: Mapping[str, Any],
) -> tuple[str, dict[str, Any], str]:
    """Return a deterministic document ID, key values, and key origin."""
    key_values: dict[str, Any] = {}
    for name in key_names:
        value = _lookup(raw, name)
        if not _present(value):
            break
        key_values[name] = value

    if len(key_values) == len(key_names) and key_values:
        material = {"source": source_id, "key": key_values}
        origin = "declared"
    else:
        key_values = {}
        material = {"source": source_id, "raw": raw}
        origin = "hash"

    encoded = json.dumps(material, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest(), key_values, origin


def normalize_event(
    source: TelemetrySource,
    raw: Mapping[str, Any],
    *,
    ingest_time: datetime,
) -> CanonicalEvent:
    """Validate and normalize one event against its source contract."""
    if not isinstance(raw, Mapping):
        raise IngestError(f"{source.id}: event must be an object")

    normalizer = NORMALIZERS.get(source.id)
    if normalizer is None:
        raise IngestError(f"No normalizer registered for source {source.id!r}")

    missing = [field for field in _required_fields(source) if not _present(_lookup(raw, field))]
    if missing:
        raise IngestError(f"{source.id}: missing required field(s): {', '.join(missing)}")

    event_time_field = str(source.data.get("event_time_field", ""))
    if not event_time_field:
        raise IngestError(f"{source.id}: event_time_field is not declared")
    event_time = parse_timestamp(
        raw.get(event_time_field),
        source=source.id,
        field=event_time_field,
    )

    key_names = source.data.get("dedup_key")
    if not isinstance(key_names, list) or not key_names:
        raise IngestError(f"{source.id}: dedup_key is not declared")
    dedup_id, dedup_key, dedup_origin = dedup_fingerprint(
        source.id,
        [str(name) for name in key_names],
        raw,
    )

    event_classes = source.data.get("event_classes")
    if not isinstance(event_classes, list) or not event_classes:
        raise IngestError(f"{source.id}: event_classes is not declared")
    declared_classes = [str(item) for item in event_classes]
    classifier = CLASSIFIERS.get(source.id)
    event_class = classifier(raw) if classifier is not None else declared_classes[0]
    if event_class not in declared_classes:
        raise IngestError(
            f"{source.id}: classifier returned undeclared event class {event_class!r}"
        )

    document: dict[str, Any] = {
        "@timestamp": format_timestamp(event_time),
        "event_time": format_timestamp(event_time),
        "ingest_time": format_timestamp(ingest_time),
        "source": source.id,
        "event_class": event_class,
        "schema_version": str(source.data.get("schema_version", "")),
        "dedup_key": dedup_key,
        "dedup_origin": dedup_origin,
        "raw": dict(raw),
    }
    document.update(normalizer(raw))

    return CanonicalEvent(
        source=source.id,
        event_class=event_class,
        event_time=event_time,
        ingest_time=ingest_time,
        document=document,
        dedup_id=dedup_id,
    )


def normalize_dataset(
    source: TelemetrySource,
    events: Sequence[Any],
    *,
    ingest_time: datetime,
) -> list[CanonicalEvent]:
    """Normalize every event, reporting the first invalid dataset item."""
    normalized: list[CanonicalEvent] = []
    for position, raw in enumerate(events, start=1):
        try:
            normalized.append(normalize_event(source, raw, ingest_time=ingest_time))
        except IngestError as exc:
            raise IngestError(f"{exc} (dataset item {position})") from exc
    return normalized


def deduplicate_events(
    events: Sequence[CanonicalEvent],
) -> tuple[list[CanonicalEvent], int]:
    """Collapse deterministic IDs, keeping the first occurrence."""
    seen: set[str] = set()
    unique: list[CanonicalEvent] = []
    for event in events:
        if event.dedup_id in seen:
            continue
        seen.add(event.dedup_id)
        unique.append(event)
    return unique, len(events) - len(unique)


def index_name(prefix: str, source_id: str, event_time: datetime) -> str:
    """Return the event-time-based daily index name."""
    utc_time = event_time.astimezone(UTC)
    return f"{prefix}-{source_id}-{utc_time:%Y.%m.%d}"


def load_dataset(source: TelemetrySource, root: Path) -> tuple[Path, list[Any]]:
    """Load, hash-check, and shape-check a source's sample dataset."""
    sample = source.data.get("sample_data")
    if not isinstance(sample, Mapping):
        raise IngestError(f"{source.id}: no sample_data contract")

    path_value = sample.get("path")
    if not isinstance(path_value, str) or not path_value:
        raise IngestError(f"{source.id}: sample_data.path is empty")
    path = root / path_value
    if not path.is_file():
        raise IngestError(f"{source.id}: sample dataset not found: {path}")

    expected_hash = sample.get("sha256")
    if isinstance(expected_hash, str) and sha256_file(path) != expected_hash.lower():
        raise IngestError(f"{source.id}: sample dataset hash does not match: {path}")

    try:
        data = read_json(path)
    except (OSError, ValueError) as exc:
        raise IngestError(f"{source.id}: cannot read sample dataset: {exc}") from exc
    if not isinstance(data, list) or not data:
        raise IngestError(f"{source.id}: sample dataset must be a non-empty JSON array")
    return path, data


class OpenSearchClient:
    """Small OpenSearch client with bulk, count, and cleanup helpers."""

    def __init__(
        self,
        base_url: str | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 30.0,
    ) -> None:
        self._client = httpx.Client(
            base_url=(base_url or config.OPENSEARCH_URL).rstrip("/"),
            timeout=timeout,
            transport=transport,
        )

    def __enter__(self) -> OpenSearchClient:
        return self

    def __exit__(self, *_: object) -> None:
        self._client.close()

    def close(self) -> None:
        self._client.close()

    def bulk(
        self,
        index: str,
        actions: Sequence[tuple[str, Mapping[str, Any]]],
        *,
        refresh: bool,
    ) -> None:
        if not actions:
            return

        lines: list[str] = []
        for doc_id, document in actions:
            lines.append(json.dumps({"index": {"_id": doc_id}}, separators=(",", ":")))
            lines.append(
                json.dumps(
                    dict(document),
                    sort_keys=True,
                    separators=(",", ":"),
                    default=str,
                )
            )
        body = "\n".join(lines) + "\n"

        try:
            response = self._client.post(
                f"/{index}/_bulk",
                content=body.encode("utf-8"),
                headers={"Content-Type": "application/x-ndjson"},
                params={"refresh": "true" if refresh else "false"},
            )
        except httpx.HTTPError as exc:
            raise IngestError(f"Could not reach OpenSearch: {exc}") from exc

        if response.status_code >= 300:
            raise IngestError(
                f"OpenSearch bulk failed with HTTP {response.status_code}: {response.text[:300]}"
            )

        try:
            payload = response.json()
        except ValueError as exc:
            raise IngestError("OpenSearch bulk returned a non-JSON response") from exc
        if not isinstance(payload, Mapping):
            raise IngestError("OpenSearch bulk returned a non-object response")
        if not payload.get("errors"):
            return

        failures: list[dict[str, Any]] = []
        items = payload.get("items")
        if isinstance(items, list):
            for item in items:
                if not isinstance(item, Mapping):
                    continue
                operation = next(iter(item.values()), None)
                if isinstance(operation, Mapping) and operation.get("error"):
                    failures.append(dict(operation))
        detail = json.dumps(failures[0], sort_keys=True)[:500] if failures else "unknown bulk error"
        raise IngestError(f"OpenSearch rejected documents: {detail}")

    def search(self, index: str, body: Mapping[str, Any]) -> dict[str, Any]:
        try:
            response = self._client.post(f"/{index}/_search", json=dict(body))
        except httpx.HTTPError as exc:
            raise IngestError(f"Could not reach OpenSearch: {exc}") from exc

        if response.status_code >= 300:
            raise IngestError(
                f"OpenSearch search failed with HTTP {response.status_code}: {response.text[:300]}"
            )
        try:
            payload = response.json()
        except ValueError as exc:
            raise IngestError("OpenSearch search returned a non-JSON response") from exc
        if not isinstance(payload, Mapping):
            raise IngestError("OpenSearch search returned a non-object response")
        return dict(payload)

    def count(self, index: str) -> int:
        try:
            response = self._client.get(f"/{index}/_count")
        except httpx.HTTPError as exc:
            raise IngestError(f"Could not reach OpenSearch: {exc}") from exc

        if response.status_code == 404:
            return 0
        if response.status_code >= 300:
            raise IngestError(
                f"OpenSearch count failed with HTTP {response.status_code}: {response.text[:300]}"
            )
        try:
            payload = response.json()
        except ValueError as exc:
            raise IngestError("OpenSearch count returned a non-JSON response") from exc
        if not isinstance(payload, Mapping) or not isinstance(payload.get("count"), int):
            raise IngestError("OpenSearch count response did not contain an integer count")
        return int(payload["count"])

    def delete_matching(self, index_pattern: str) -> None:
        try:
            response = self._client.delete(f"/{index_pattern}")
        except httpx.HTTPError as exc:
            raise IngestError(f"Could not reach OpenSearch: {exc}") from exc

        if response.status_code == 404:
            return
        if response.status_code >= 300:
            raise IngestError(
                f"OpenSearch delete failed with HTTP {response.status_code}: {response.text[:300]}"
            )


def write_events(
    client: OpenSearchClient,
    events: Sequence[CanonicalEvent],
    *,
    index_prefix: str,
    refresh: bool,
    batch_size: int,
) -> tuple[int, dict[str, int]]:
    """Write events in batches and return written count and index counts."""
    if batch_size < 1:
        raise IngestError("batch_size must be at least 1")

    grouped: dict[str, list[CanonicalEvent]] = {}
    for event in events:
        target = index_name(index_prefix, event.source, event.event_time)
        grouped.setdefault(target, []).append(event)

    written = 0
    for target in sorted(grouped):
        batch = grouped[target]
        for start in range(0, len(batch), batch_size):
            chunk = batch[start : start + batch_size]
            client.bulk(
                target,
                [(event.dedup_id, event.document) for event in chunk],
                refresh=refresh,
            )
            written += len(chunk)

    counts = {target: client.count(target) for target in sorted(grouped)} if refresh else {}
    return written, counts


def ingest_source(
    source: TelemetrySource,
    root: Path = config.ROOT,
    *,
    client: OpenSearchClient | None = None,
    ingest_time: datetime | None = None,
    index_prefix: str = config.EVENTS_INDEX_PREFIX,
    refresh: bool = True,
    batch_size: int = 500,
    dry_run: bool = False,
) -> IngestResult:
    """Normalize and ingest one source's sample dataset."""
    dataset, raw_events = load_dataset(source, root)
    event_time = ingest_time or datetime.now(UTC)
    normalized = normalize_dataset(source, raw_events, ingest_time=event_time)
    unique, duplicates = deduplicate_events(normalized)
    indices = tuple(
        sorted({index_name(index_prefix, event.source, event.event_time) for event in unique})
    )

    if dry_run:
        return IngestResult(
            source=source.id,
            dataset=dataset,
            read=len(normalized),
            unique=len(unique),
            duplicates=duplicates,
            indices=indices,
            written=0,
            counts={},
            dry_run=True,
        )

    if client is None:
        with OpenSearchClient() as active:
            written, counts = write_events(
                active,
                unique,
                index_prefix=index_prefix,
                refresh=refresh,
                batch_size=batch_size,
            )
    else:
        written, counts = write_events(
            client,
            unique,
            index_prefix=index_prefix,
            refresh=refresh,
            batch_size=batch_size,
        )

    return IngestResult(
        source=source.id,
        dataset=dataset,
        read=len(normalized),
        unique=len(unique),
        duplicates=duplicates,
        indices=indices,
        written=written,
        counts=counts,
        dry_run=False,
    )


def load_domain_sources(
    domain: str,
    root: Path = config.ROOT,
    requested: Sequence[str] = (),
) -> list[TelemetrySource]:
    """Load and validate the selected source contracts for a domain."""
    supported = DOMAIN_SOURCES.get(domain)
    if supported is None:
        raise IngestError(f"Unknown ingest domain: {domain}")

    sources = {source.id: source for source in load_sources(root)}
    source_ids = list(dict.fromkeys(requested)) or list(supported)

    unknown = [source_id for source_id in source_ids if source_id not in sources]
    if unknown:
        raise IngestError(f"Unknown telemetry source(s): {', '.join(unknown)}")

    unsupported = [source_id for source_id in source_ids if source_id not in supported]
    if unsupported:
        raise IngestError(f"Not {domain} source(s): {', '.join(unsupported)}")

    return [sources[source_id] for source_id in source_ids]


def load_identity_sources(
    root: Path = config.ROOT,
    requested: Sequence[str] = (),
) -> list[TelemetrySource]:
    """Load and validate the selected identity source contracts."""
    return load_domain_sources("identity", root, requested)


def load_endpoint_sources(
    root: Path = config.ROOT,
    requested: Sequence[str] = (),
) -> list[TelemetrySource]:
    """Load and validate the selected endpoint source contracts."""
    return load_domain_sources("endpoint", root, requested)


def load_cloud_sources(
    root: Path = config.ROOT,
    requested: Sequence[str] = (),
) -> list[TelemetrySource]:
    """Load and validate the selected cloud source contracts."""
    return load_domain_sources("cloud", root, requested)


def load_saas_sources(
    root: Path = config.ROOT,
    requested: Sequence[str] = (),
) -> list[TelemetrySource]:
    """Load and validate the selected SaaS source contracts."""
    return load_domain_sources("saas", root, requested)


def load_network_sources(
    root: Path = config.ROOT,
    requested: Sequence[str] = (),
) -> list[TelemetrySource]:
    """Load and validate the selected network source contracts."""
    return load_domain_sources("network", root, requested)


def load_kubernetes_sources(
    root: Path = config.ROOT,
    requested: Sequence[str] = (),
) -> list[TelemetrySource]:
    """Load and validate the selected Kubernetes source contracts."""
    return load_domain_sources("kubernetes", root, requested)


def load_agent_sources(
    root: Path = config.ROOT,
    requested: Sequence[str] = (),
) -> list[TelemetrySource]:
    """Load and validate the selected AI agent source contracts."""
    return load_domain_sources("agent", root, requested)


def ingest_domain(
    domain: str,
    root: Path = config.ROOT,
    *,
    sources: Sequence[str] = (),
    client: OpenSearchClient | None = None,
    ingest_time: datetime | None = None,
    index_prefix: str = config.EVENTS_INDEX_PREFIX,
    refresh: bool = True,
    batch_size: int = 500,
    dry_run: bool = False,
) -> list[IngestResult]:
    """Ingest all selected sources for one telemetry domain."""
    selected = load_domain_sources(domain, root, sources)

    def run(active: OpenSearchClient | None) -> list[IngestResult]:
        return [
            ingest_source(
                source,
                root,
                client=active,
                ingest_time=ingest_time,
                index_prefix=index_prefix,
                refresh=refresh,
                batch_size=batch_size,
                dry_run=dry_run,
            )
            for source in selected
        ]

    if dry_run or client is not None:
        return run(client)
    with OpenSearchClient() as active:
        return run(active)


def ingest_identity(
    root: Path = config.ROOT,
    *,
    sources: Sequence[str] = (),
    client: OpenSearchClient | None = None,
    ingest_time: datetime | None = None,
    index_prefix: str = config.EVENTS_INDEX_PREFIX,
    refresh: bool = True,
    batch_size: int = 500,
    dry_run: bool = False,
) -> list[IngestResult]:
    """Ingest all selected identity sources into OpenSearch."""
    return ingest_domain(
        "identity",
        root,
        sources=sources,
        client=client,
        ingest_time=ingest_time,
        index_prefix=index_prefix,
        refresh=refresh,
        batch_size=batch_size,
        dry_run=dry_run,
    )


def ingest_endpoint(
    root: Path = config.ROOT,
    *,
    sources: Sequence[str] = (),
    client: OpenSearchClient | None = None,
    ingest_time: datetime | None = None,
    index_prefix: str = config.EVENTS_INDEX_PREFIX,
    refresh: bool = True,
    batch_size: int = 500,
    dry_run: bool = False,
) -> list[IngestResult]:
    """Ingest all selected endpoint sources into OpenSearch."""
    return ingest_domain(
        "endpoint",
        root,
        sources=sources,
        client=client,
        ingest_time=ingest_time,
        index_prefix=index_prefix,
        refresh=refresh,
        batch_size=batch_size,
        dry_run=dry_run,
    )


def ingest_cloud(
    root: Path = config.ROOT,
    *,
    sources: Sequence[str] = (),
    client: OpenSearchClient | None = None,
    ingest_time: datetime | None = None,
    index_prefix: str = config.EVENTS_INDEX_PREFIX,
    refresh: bool = True,
    batch_size: int = 500,
    dry_run: bool = False,
) -> list[IngestResult]:
    """Ingest all selected cloud sources into OpenSearch."""
    return ingest_domain(
        "cloud",
        root,
        sources=sources,
        client=client,
        ingest_time=ingest_time,
        index_prefix=index_prefix,
        refresh=refresh,
        batch_size=batch_size,
        dry_run=dry_run,
    )


def ingest_saas(
    root: Path = config.ROOT,
    *,
    sources: Sequence[str] = (),
    client: OpenSearchClient | None = None,
    ingest_time: datetime | None = None,
    index_prefix: str = config.EVENTS_INDEX_PREFIX,
    refresh: bool = True,
    batch_size: int = 500,
    dry_run: bool = False,
) -> list[IngestResult]:
    """Ingest all selected SaaS sources into OpenSearch."""
    return ingest_domain(
        "saas",
        root,
        sources=sources,
        client=client,
        ingest_time=ingest_time,
        index_prefix=index_prefix,
        refresh=refresh,
        batch_size=batch_size,
        dry_run=dry_run,
    )


def ingest_network(
    root: Path = config.ROOT,
    *,
    sources: Sequence[str] = (),
    client: OpenSearchClient | None = None,
    ingest_time: datetime | None = None,
    index_prefix: str = config.EVENTS_INDEX_PREFIX,
    refresh: bool = True,
    batch_size: int = 500,
    dry_run: bool = False,
) -> list[IngestResult]:
    """Ingest all selected network sources into OpenSearch."""
    return ingest_domain(
        "network",
        root,
        sources=sources,
        client=client,
        ingest_time=ingest_time,
        index_prefix=index_prefix,
        refresh=refresh,
        batch_size=batch_size,
        dry_run=dry_run,
    )


def ingest_kubernetes(
    root: Path = config.ROOT,
    *,
    sources: Sequence[str] = (),
    client: OpenSearchClient | None = None,
    ingest_time: datetime | None = None,
    index_prefix: str = config.EVENTS_INDEX_PREFIX,
    refresh: bool = True,
    batch_size: int = 500,
    dry_run: bool = False,
) -> list[IngestResult]:
    """Ingest all selected Kubernetes sources into OpenSearch."""
    return ingest_domain(
        "kubernetes",
        root,
        sources=sources,
        client=client,
        ingest_time=ingest_time,
        index_prefix=index_prefix,
        refresh=refresh,
        batch_size=batch_size,
        dry_run=dry_run,
    )


def ingest_agent(
    root: Path = config.ROOT,
    *,
    sources: Sequence[str] = (),
    client: OpenSearchClient | None = None,
    ingest_time: datetime | None = None,
    index_prefix: str = config.EVENTS_INDEX_PREFIX,
    refresh: bool = True,
    batch_size: int = 500,
    dry_run: bool = False,
) -> list[IngestResult]:
    """Ingest all selected AI agent sources into OpenSearch."""
    return ingest_domain(
        "agent",
        root,
        sources=sources,
        client=client,
        ingest_time=ingest_time,
        index_prefix=index_prefix,
        refresh=refresh,
        batch_size=batch_size,
        dry_run=dry_run,
    )
