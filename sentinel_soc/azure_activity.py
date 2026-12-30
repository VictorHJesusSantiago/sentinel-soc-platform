"""Azure Activity Log mapping for defensive subscription monitoring."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .validation import ValidationError, bounded_json, clean_text, event_time


_PRIVILEGE_TERMS = ("roleassignments/write", "roledefinitions/write", "roleassignments/delete",
                    "roledefinitions/delete", "authorization/policies/write")


def is_azure_activity_record(record: Any) -> bool:
    return isinstance(record, dict) and isinstance(record.get("eventTimestamp"), str) \
        and isinstance(record.get("operationName"), (str, dict)) \
        and isinstance(record.get("status"), (str, dict))


def parse_azure_activity_record(record: Any, source_id: str = "source-synthetic") -> dict[str, Any]:
    """Normalize one Azure Activity event and omit claims and request/response bodies."""
    if not isinstance(record, dict):
        raise ValidationError("Azure Activity record must be a JSON object")
    bounded_json(record)
    timestamp = event_time(record.get("eventTimestamp"))
    operation = _localized(record.get("operationName"), "operationName", 256, required=True)
    category = _localized(record.get("category"), "category", 64)
    event_name = _localized(record.get("eventName"), "eventName", 128)
    status = _localized(record.get("status"), "status", 64)
    level = _text(record.get("level", "Informational"), "level", 32)
    caller = _optional_text(record.get("caller"), "caller", 256)
    caller_ip_value = _optional_text(record.get("callerIpAddress"), "callerIpAddress", 256)
    http_request = _object(record.get("httpRequest", {}), "httpRequest")
    if caller_ip_value is None:
        caller_ip_value = _optional_text(http_request.get("clientIpAddress"), "clientIpAddress", 256)
    caller_ip, caller_label = _address(caller_ip_value)
    authorization = _object(record.get("authorization", {}), "authorization")
    action = _optional_text(authorization.get("action"), "authorization.action", 256)
    resource_type = _localized(record.get("resourceType"), "resourceType", 128)
    resource_provider = _localized(record.get("resourceProviderName"), "resourceProviderName", 128)
    resource_group = _optional_text(record.get("resourceGroupName"), "resourceGroupName", 128)
    substatus = _localized(record.get("subStatus"), "subStatus", 128)
    status_code = _status_code(substatus)
    operation_id = _optional_text(record.get("operationId"), "operationId", 128)
    correlation_id = _optional_text(record.get("correlationId"), "correlationId", 128)
    event_id = _optional_text(record.get("eventDataId"), "eventDataId", 128)
    subscription_id = _optional_text(record.get("subscriptionId"), "subscriptionId", 128)
    event_type, outcome, severity = _classify(operation, action, category, status, level, status_code)
    return {
        "source_id": source_id,
        "occurred_at": timestamp,
        "event_type": event_type,
        "severity": severity,
        "actor": caller[:128] if caller else None,
        "source_ip": caller_ip,
        "destination_ip": None,
        "outcome": outcome,
        "country": None,
        "attributes": {
            "cloud_provider": "azure",
            "event_id": event_id,
            "event_name": event_name,
            "operation_name": operation,
            "operation_id": operation_id,
            "correlation_id": correlation_id,
            "category": category,
            "status": status,
            "status_code": status_code,
            "level": level,
            "authorization_action": action,
            "resource_type": resource_type,
            "resource_provider": resource_provider,
            "resource_group": resource_group,
            "subscription_id": subscription_id,
            "caller_address_label": caller_label,
        },
    }


def _classify(operation: str, action: str | None, category: str | None, status: str | None,
              level: str, status_code: int | None) -> tuple[str, str, str]:
    lowered = (operation + " " + (action or "")).lower()
    status_value = (status or "").lower()
    level_value = level.lower()
    if any(term in lowered for term in _PRIVILEGE_TERMS):
        if status_value in {"failed", "failure", "denied"}:
            return "azure_privilege_change", "failure", "HIGH"
        if status_value in {"succeeded", "success", "created", "accepted"}:
            return "azure_privilege_change", "success", "HIGH"
        return "azure_privilege_change", "unknown", "HIGH"
    if status_value in {"failed", "failure", "denied"}:
        severity = "HIGH" if status_code in {401, 403} or level_value in {"critical", "error"} else "MEDIUM"
        return "azure_operation_error", "failure", severity
    if any(term in lowered for term in ("/delete", "delete", "/write", "create", "update")):
        if status_value in {"succeeded", "success", "created", "accepted"}:
            return "azure_resource_change", "success", "MEDIUM"
    if category and category.lower() in {"security", "policy"}:
        return "azure_security_event", "unknown", _level(level_value)
    outcome = "success" if status_value in {"succeeded", "success", "created", "accepted"} \
        else "unknown"
    return "azure_activity_event", outcome, _level(level_value)


def _level(value: str) -> str:
    return {"critical": "CRITICAL", "error": "HIGH", "warning": "MEDIUM",
            "informational": "INFO", "information": "INFO"}.get(value, "INFO")


def _status_code(value: str | None) -> int | None:
    if value is None or value == "":
        return None
    match = re.search(r"\b([1-5]\d\d)\b", value)
    if match:
        return int(match.group(1))
    if value.isdigit():
        code = int(value)
        if 100 <= code <= 599:
            return code
    return None


def _localized(value: Any, field: str, maximum: int, required: bool = False) -> str | None:
    if isinstance(value, dict):
        value = value.get("value")
    if value is None or value == "":
        if required:
            raise ValidationError(f"Azure {field}.value is required")
        return None
    return clean_text(value, f"Azure {field}", maximum, 1)


def _address(value: str | None) -> tuple[str | None, str | None]:
    if value is None or value == "":
        return None, None
    try:
        return str(ipaddress.ip_address(value)), None
    except ValueError:
        if re.fullmatch(r"\d+(?:\.\d+){3}", value) or ":" in value:
            raise ValidationError("Azure callerIpAddress is malformed")
        return None, value[:253]


def _object(value: Any, field: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValidationError(f"Azure {field} must be an object")
    return value


def _text(value: Any, field: str, maximum: int) -> str:
    return clean_text(value, f"Azure {field}", maximum, 1)


def _optional_text(value: Any, field: str, maximum: int) -> str | None:
    if value is None or value == "":
        return None
    return clean_text(value, f"Azure {field}", maximum, 1)
