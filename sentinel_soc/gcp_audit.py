"""Google Cloud Audit Logs mapping for tenant-scoped defensive monitoring."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .validation import ValidationError, bounded_json, clean_text, event_time


_RESOURCE_LABELS = {"project_id", "location", "zone", "cluster_name", "instance_id", "bucket_name"}


def is_gcp_audit_record(record: Any) -> bool:
    if not isinstance(record, dict):
        return False
    payload = record.get("protoPayload")
    if not isinstance(payload, dict):
        return False
    return payload.get("@type") == "type.googleapis.com/google.cloud.audit.AuditLog" \
        or (isinstance(payload.get("serviceName"), str) and isinstance(payload.get("methodName"), str))


def parse_gcp_audit_record(record: Any, source_id: str = "source-synthetic") -> dict[str, Any]:
    """Normalize a Cloud Audit Log while excluding arbitrary request and response data."""
    if not isinstance(record, dict):
        raise ValidationError("Google Cloud audit record must be a JSON object")
    bounded_json(record)
    payload = _object(record.get("protoPayload"), "protoPayload", required=True)
    service = _text(payload.get("serviceName"), "serviceName", 128)
    method = _text(payload.get("methodName"), "methodName", 256)
    timestamp = event_time(record.get("timestamp"))
    auth_info = _object(payload.get("authenticationInfo", {}), "authenticationInfo")
    metadata = _object(payload.get("requestMetadata", {}), "requestMetadata")
    resource = _object(record.get("resource", {}), "resource")
    principal = _optional_text(auth_info.get("principalEmail"), "principalEmail", 256)
    if principal is None:
        principal = _optional_text(auth_info.get("principalSubject"), "principalSubject", 256)
    caller_value = _optional_text(metadata.get("callerIp"), "callerIp", 256)
    caller_ip, caller_label = _address(caller_value)
    status = _object(payload.get("status", {}), "status")
    status_code = _integer(status.get("code"), "status.code", 0, 16)
    status_message = _optional_text(status.get("message"), "status.message", 256)
    decisions = _authorization_decisions(payload.get("authorizationInfo", []))
    log_severity = _optional_text(record.get("severity"), "severity", 32)
    event_type, outcome, severity = _classify(method, status_code, log_severity)
    labels = _resource_labels(resource.get("labels", {}))
    operation = _object(record.get("operation", {}), "operation")
    return {
        "source_id": source_id,
        "occurred_at": timestamp,
        "event_type": event_type,
        "severity": severity,
        "actor": principal[:128] if principal else None,
        "source_ip": caller_ip,
        "destination_ip": None,
        "outcome": outcome,
        "country": None,
        "attributes": {
            "cloud_provider": "gcp",
            "audit_log_name": _optional_text(record.get("logName"), "logName", 512),
            "insert_id": _optional_text(record.get("insertId"), "insertId", 128),
            "service_name": service,
            "method_name": method,
            "resource_type": _optional_text(resource.get("type"), "resource.type", 128),
            "resource_labels": labels,
            "caller_address_label": caller_label,
            "status_code": status_code,
            "status_message": status_message,
            "log_severity": log_severity,
            "operation_id": _optional_text(operation.get("id"), "operation.id", 128),
            "authorization_decisions": decisions,
        },
    }


def _classify(method: str, status: int | None, log_severity: str | None) -> tuple[str, str, str]:
    lowered = method.lower()
    if status not in (None, 0):
        return ("gcp_policy_denied", "failure", "HIGH") if status == 7 \
            else ("gcp_api_error", "failure", "MEDIUM")
    if any(term in lowered for term in ("setiampolicy", "createcustomrole", "deletecustomrole", "setiam")):
        return "gcp_policy_change", "success" if status == 0 else "unknown", "HIGH"
    if any(term in lowered for term in ("updatesink", "deletesink", "setauditconfig", "logging.config")):
        return "gcp_logging_control_change", "success" if status == 0 else "unknown", "HIGH"
    if any(term in lowered for term in (".delete", "delete", "disable")):
        return "gcp_resource_change", "success" if status == 0 else "unknown", "MEDIUM"
    level = (log_severity or "").upper()
    mapped = {"EMERGENCY": "CRITICAL", "ALERT": "CRITICAL", "CRITICAL": "CRITICAL",
              "ERROR": "HIGH", "WARNING": "MEDIUM", "NOTICE": "LOW"}.get(level, "INFO")
    return "gcp_audit_event", "success" if status == 0 else "unknown", mapped


def _authorization_decisions(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or len(value) > 128:
        raise ValidationError("Google Cloud authorizationInfo must be a bounded array")
    result = []
    for index, item in enumerate(value):
        entry = _object(item, f"authorizationInfo[{index}]")
        permission = _optional_text(entry.get("permission"), "authorization permission", 256)
        granted = entry.get("granted")
        if granted is not None and not isinstance(granted, bool):
            raise ValidationError("Google Cloud authorization granted must be boolean")
        result.append({"permission": permission, "granted": granted})
    return result


def _resource_labels(value: Any) -> dict[str, str]:
    if not isinstance(value, dict) or len(value) > 128:
        raise ValidationError("Google Cloud resource labels must be a bounded object")
    return {key: clean_text(value[key], f"resource.labels.{key}", 128, 1)
            for key in sorted(_RESOURCE_LABELS.intersection(value))}


def _address(value: str | None) -> tuple[str | None, str | None]:
    if value is None or value == "":
        return None, None
    try:
        return str(ipaddress.ip_address(value)), None
    except ValueError:
        if re.fullmatch(r"\d+(?:\.\d+){3}", value) or ":" in value:
            raise ValidationError("Google Cloud callerIp is malformed")
        return None, value[:253]


def _integer(value: Any, field: str, minimum: int, maximum: int) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValidationError(f"Google Cloud {field} is outside its supported range")
    return value


def _object(value: Any, field: str, required: bool = False) -> dict[str, Any]:
    if value is None and not required:
        return {}
    if not isinstance(value, dict):
        raise ValidationError(f"Google Cloud {field} must be an object")
    return value


def _text(value: Any, field: str, maximum: int) -> str:
    return clean_text(value, field, maximum, 1)


def _optional_text(value: Any, field: str, maximum: int) -> str | None:
    if value is None or value == "":
        return None
    return clean_text(value, field, maximum, 1)
