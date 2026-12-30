"""AWS CloudTrail management-event mapping for defensive event review."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .validation import ValidationError, bounded_json, clean_text, event_time


_VERSION = re.compile(r"^\d{1,2}\.\d{1,2}$")
_PRIVILEGED_ACTIONS = {
    "AddUserToGroup", "AttachGroupPolicy", "AttachRolePolicy", "AttachUserPolicy",
    "CreateAccessKey", "CreateLoginProfile", "CreatePolicy", "CreatePolicyVersion",
    "CreateRole", "CreateUser", "DeleteLoginProfile", "DetachRolePolicy",
    "PutGroupPolicy", "PutRolePolicy", "PutUserPolicy", "UpdateAssumeRolePolicy",
    "UpdateLoginProfile", "UpdateRole", "UpdateUser",
}
_SECURITY_CONTROL_ACTIONS = {
    "DeleteDetector", "DeleteTrail", "DisableSecurityHub", "PutEventSelectors",
    "StopLogging", "UpdateTrail",
}


def is_cloudtrail_record(record: Any) -> bool:
    return isinstance(record, dict) and isinstance(record.get("eventSource"), str) \
        and isinstance(record.get("eventName"), str) and "userIdentity" in record


def parse_cloudtrail(record: Any, source_id: str = "source-synthetic") -> dict[str, Any]:
    """Map one CloudTrail event record while retaining only selected safe fields."""
    if not isinstance(record, dict):
        raise ValidationError("CloudTrail record must be a JSON object")
    bounded_json(record)
    version = _text(record.get("eventVersion"), "eventVersion", 16)
    if not _VERSION.fullmatch(version):
        raise ValidationError("CloudTrail eventVersion must use major.minor notation")
    event_source = _text(record.get("eventSource"), "eventSource", 128)
    event_name = _text(record.get("eventName"), "eventName", 128)
    timestamp = event_time(record.get("eventTime"))
    identity = record.get("userIdentity")
    if not isinstance(identity, dict):
        raise ValidationError("CloudTrail userIdentity must be a JSON object")
    actor = _identity_name(identity)
    source_label = _text_optional(record.get("sourceIPAddress"), "sourceIPAddress", 256)
    source_ip = _ip_if_address(source_label)
    error_code = _text_optional(record.get("errorCode"), "errorCode", 128)
    read_only = record.get("readOnly")
    if read_only is not None and not isinstance(read_only, bool):
        raise ValidationError("CloudTrail readOnly must be a boolean")
    management_event = record.get("managementEvent")
    if management_event is not None and not isinstance(management_event, bool):
        raise ValidationError("CloudTrail managementEvent must be a boolean")
    event_type, outcome, severity = _classify_event(event_name, error_code, identity)
    event_id = _text_optional(record.get("eventID"), "eventID", 128)
    request_id = _text_optional(record.get("requestID"), "requestID", 128)
    category = _text_optional(record.get("eventCategory"), "eventCategory", 64)
    region = _text_optional(record.get("awsRegion"), "awsRegion", 64)
    account = _text_optional(record.get("recipientAccountId"), "recipientAccountId", 32)
    identity_type = _text_optional(identity.get("type"), "identity type", 64)
    return {
        "source_id": source_id,
        "occurred_at": timestamp,
        "event_type": event_type,
        "severity": severity,
        "actor": actor,
        "source_ip": source_ip,
        "destination_ip": None,
        "outcome": outcome,
        "country": None,
        "attributes": {
            "cloud_provider": "aws",
            "cloudtrail_version": version,
            "event_source": event_source,
            "event_name": event_name,
            "event_id": event_id,
            "request_id": request_id,
            "event_category": category,
            "aws_region": region,
            "recipient_account_id": account,
            "identity_type": identity_type,
            "source_address_label": source_label,
            "error_code": error_code,
            "read_only": read_only,
            "management_event": management_event,
        },
    }


def _classify_event(event_name: str, error_code: str | None,
                    identity: dict[str, Any]) -> tuple[str, str, str]:
    lowered = event_name.lower()
    if event_name == "ConsoleLogin":
        failure = bool(error_code) or identity.get("type") == "Unknown"
        return ("auth_failure", "failure", "HIGH") if failure else ("auth_success", "success", "INFO")
    if error_code:
        return "cloud_api_error", "failure", "MEDIUM"
    if event_name in _PRIVILEGED_ACTIONS:
        return "privilege_change", "success", "HIGH"
    if event_name in _SECURITY_CONTROL_ACTIONS:
        return "cloud_security_control_change", "success", "HIGH"
    if any(term in lowered for term in ("delete", "revoke", "disable", "stop")):
        return "cloud_resource_change", "success", "MEDIUM"
    if identity.get("type") == "Root":
        return "cloud_root_activity", "success", "HIGH"
    return "cloud_audit_event", "success", "INFO"


def _identity_name(identity: dict[str, Any]) -> str | None:
    session = identity.get("sessionContext")
    issuer = session.get("sessionIssuer") if isinstance(session, dict) else None
    candidates = (
        identity.get("userName"),
        issuer.get("userName") if isinstance(issuer, dict) else None,
        identity.get("principalId"),
        identity.get("arn"),
    )
    for candidate in candidates:
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()[:128]
    return None


def _ip_if_address(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if re.fullmatch(r"\d+(?:\.\d+){3}", value) or ":" in value:
            raise ValidationError("CloudTrail sourceIPAddress is malformed")
        return None


def _text(value: Any, field: str, maximum: int) -> str:
    return clean_text(value, field, maximum, 1)


def _text_optional(value: Any, field: str, maximum: int) -> str | None:
    if value is None or value == "":
        return None
    return clean_text(value, field, maximum, 1)
