"""OpenTelemetry Logs JSON record normalization for local observability feeds."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from .validation import ValidationError, bounded_json, clean_text, event_time


_ATTRIBUTE_ALLOWLIST = {
    "client.address", "client.port", "enduser.id", "event.name", "event.outcome",
    "http.request.method", "http.response.status_code", "network.peer.address",
    "network.peer.port", "service.name", "service.version", "host.name", "url.path",
    "user.name", "auth.result", "error.type",
}
_SENSITIVE_BODY_KEYS = {"message", "event.name", "error.type", "error.message"}


def is_opentelemetry_record(record: Any) -> bool:
    return isinstance(record, dict) and (
        "timeUnixNano" in record or "severityNumber" in record or "instrumentationScope" in record
    ) and ("body" in record or "severityText" in record or "eventName" in record)


def parse_opentelemetry_record(record: Any, source_id: str = "source-synthetic") -> dict[str, Any]:
    """Map one OTLP JSON LogRecord, retaining selected resource and event attributes."""
    if not isinstance(record, dict):
        raise ValidationError("OpenTelemetry log record must be a JSON object")
    bounded_json(record)
    occurred_at = _timestamp(record.get("timeUnixNano"), record.get("observedTimeUnixNano"))
    severity_number = _integer(record.get("severityNumber"), "severityNumber", 0, 24)
    severity_text = _optional_text(record.get("severityText"), "severityText", 64)
    mapped_severity = _severity(severity_number, severity_text)
    attributes = _read_attributes(record.get("attributes", []), "attributes")
    resource = _read_resource(record.get("resource", {}))
    event_name = _optional_text(record.get("eventName"), "eventName", 128) or attributes.get("event.name")
    body, body_kind = _body_text(record.get("body"))
    source_value = attributes.get("client.address") or attributes.get("network.peer.address")
    source_ip, source_address_label = _address(source_value, "client.address")
    actor = attributes.get("user.name") or attributes.get("enduser.id")
    status = _integer(attributes.get("http.response.status_code"), "http.response.status_code", 100, 599)
    outcome_value = attributes.get("event.outcome") or attributes.get("auth.result")
    event_type, outcome, final_severity = _classify(event_name, outcome_value, status, mapped_severity)
    trace_id = _identifier(record.get("traceId"), "traceId", 32)
    span_id = _identifier(record.get("spanId"), "spanId", 16)
    trace_flags = _integer(record.get("traceFlags"), "traceFlags", 0, 255)
    scope = _read_scope(record.get("instrumentationScope", record.get("scope", {})))
    safe_attributes = {key: value for key, value in attributes.items() if key not in {
        "client.address", "network.peer.address", "user.name", "enduser.id",
    }}
    return {
        "source_id": source_id,
        "occurred_at": occurred_at,
        "event_type": event_type,
        "severity": final_severity,
        "actor": actor[:128] if actor else None,
        "source_ip": source_ip,
        "destination_ip": None,
        "outcome": outcome,
        "country": None,
        "attributes": {
            "telemetry_source": "opentelemetry",
            "severity_text": severity_text,
            "severity_number": severity_number,
            "event_name": event_name,
            "body": body,
            "body_kind": body_kind,
            "resource": resource,
            "instrumentation_scope": scope,
            "event_attributes": safe_attributes,
            "http_status": status,
            "source_address_label": source_address_label,
            "http_method": attributes.get("http.request.method"),
            "url_path": _safe_path(attributes.get("url.path")),
            "service_name": resource.get("service.name"),
            "host_name": resource.get("host.name"),
            "trace_id": trace_id,
            "span_id": span_id,
            "trace_flags": trace_flags,
        },
    }


def _read_attributes(value: Any, field: str) -> dict[str, Any]:
    if isinstance(value, dict):
        pairs = list(value.items())
    elif isinstance(value, list):
        if len(value) > 128:
            raise ValidationError(f"OpenTelemetry {field} contains too many attributes")
        pairs = []
        for item in value:
            if not isinstance(item, dict) or not isinstance(item.get("key"), str):
                raise ValidationError(f"OpenTelemetry {field} entries need a key")
            pairs.append((item["key"], item.get("value")))
    else:
        raise ValidationError(f"OpenTelemetry {field} must be an object or KeyValue array")
    if len(pairs) > 128:
        raise ValidationError(f"OpenTelemetry {field} contains too many attributes")
    result: dict[str, Any] = {}
    for raw_key, raw_value in pairs:
        key = clean_text(raw_key, f"{field}.key", 128, 1)
        if key not in _ATTRIBUTE_ALLOWLIST:
            continue
        if key in result:
            raise ValidationError(f"OpenTelemetry {field} contains duplicate selected keys")
        mapped = _any_value(raw_value, f"{field}.{key}")
        if key == "url.path" and isinstance(mapped, str):
            mapped = _safe_path(mapped)
        if key in {"client.address", "enduser.id", "event.name", "event.outcome", "service.name",
                   "service.version", "host.name", "url.path", "user.name", "auth.result", "error.type"}:
            if not isinstance(mapped, str):
                raise ValidationError(f"OpenTelemetry {field}.{key} must be text")
        if key in {"client.port", "network.peer.port", "http.response.status_code"}:
            if isinstance(mapped, bool) or not isinstance(mapped, int):
                raise ValidationError(f"OpenTelemetry {field}.{key} must be an integer")
            minimum, maximum = (100, 599) if key == "http.response.status_code" else (0, 65_535)
            if not minimum <= mapped <= maximum:
                raise ValidationError(f"OpenTelemetry {field}.{key} is outside its supported range")
        result[key] = mapped
    return result


def _read_resource(value: Any) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValidationError("OpenTelemetry resource must be an object")
    attributes = _read_attributes(value.get("attributes", []), "resource.attributes")
    selected = {key: child for key, child in attributes.items()
                if key in {"service.name", "service.version", "host.name"}}
    return {key: str(child)[:253] for key, child in selected.items()}


def _read_scope(value: Any) -> dict[str, str | None]:
    if value is None:
        return {"name": None, "version": None}
    if not isinstance(value, dict):
        raise ValidationError("OpenTelemetry instrumentationScope must be an object")
    return {
        "name": _optional_text(value.get("name"), "instrumentationScope.name", 128),
        "version": _optional_text(value.get("version"), "instrumentationScope.version", 64),
    }


def _any_value(value: Any, field: str) -> Any:
    if isinstance(value, dict):
        if len(value) != 1:
            raise ValidationError(f"{field} must contain one OpenTelemetry AnyValue field")
        key, raw = next(iter(value.items()))
        if key == "stringValue":
            return clean_text(raw, field, 2_048, 0)
        if key in {"boolValue", "intValue", "doubleValue"}:
            if key == "boolValue" and not isinstance(raw, bool):
                raise ValidationError(f"{field} boolValue must be boolean")
            if key == "intValue":
                if isinstance(raw, bool) or not re.fullmatch(r"-?\d{1,20}", str(raw)):
                    raise ValidationError(f"{field} intValue must be an integer")
                return int(raw)
            if key == "doubleValue" and (isinstance(raw, bool) or not isinstance(raw, (int, float))):
                raise ValidationError(f"{field} doubleValue must be numeric")
            return raw
        if key in {"arrayValue", "kvlistValue", "bytesValue"}:
            return "[structured value omitted]"
        raise ValidationError(f"{field} uses an unsupported AnyValue field")
    if value is None or isinstance(value, (str, int, float, bool)):
        if isinstance(value, str):
            return clean_text(value, field, 2_048, 0)
        return value
    raise ValidationError(f"{field} has an unsupported value type")


def _body_text(value: Any) -> tuple[str | None, str | None]:
    if value is None:
        return None, None
    if isinstance(value, dict):
        if len(value) != 1:
            raise ValidationError("OpenTelemetry body must use one AnyValue field")
        key, body = next(iter(value.items()))
        if key == "stringValue":
            return clean_text(body, "body.stringValue", 2_048, 0), "string"
        if key in {"boolValue", "intValue", "doubleValue"}:
            typed = _any_value(value, "body")
            return str(typed), key.removesuffix("Value")
        if key in {"arrayValue", "kvlistValue", "bytesValue"}:
            return "[structured body omitted]", key.removesuffix("Value")
        raise ValidationError("OpenTelemetry body uses an unsupported AnyValue field")
    if isinstance(value, str):
        return clean_text(value, "body", 2_048, 0), "string"
    if isinstance(value, (int, float, bool)):
        return str(value), type(value).__name__
    raise ValidationError("OpenTelemetry body has an unsupported type")


def _timestamp(value: Any, observed: Any) -> str:
    candidate = value if value not in (None, "0", 0) else observed
    if isinstance(candidate, bool) or not isinstance(candidate, (str, int)) \
            or not re.fullmatch(r"\d{1,20}", str(candidate)):
        raise ValidationError("OpenTelemetry timestamp must be Unix nanoseconds")
    try:
        nanos = int(candidate)
    except (ValueError, OverflowError) as error:
        raise ValidationError("OpenTelemetry timestamp must be Unix nanoseconds") from error
    if nanos < 946_684_800_000_000_000 or nanos > 4_102_444_800_000_000_000:
        raise ValidationError("OpenTelemetry timestamp is outside the supported range")
    try:
        seconds, micros = divmod(nanos, 1_000_000_000)
        timestamp = datetime.fromtimestamp(seconds, timezone.utc).replace(
            microsecond=micros // 1_000
        ).isoformat(timespec="microseconds")
    except (OverflowError, OSError, ValueError) as error:
        raise ValidationError("OpenTelemetry timestamp is outside the supported range") from error
    return event_time(timestamp)


def _severity(number: int | None, text: str | None) -> str:
    if number is not None:
        if number >= 21:
            return "CRITICAL"
        if number >= 17:
            return "HIGH"
        if number >= 13:
            return "MEDIUM"
        return "INFO"
    normalized = (text or "").upper()
    if normalized in {"FATAL", "CRITICAL", "EMERGENCY", "ALERT"}:
        return "CRITICAL"
    if normalized in {"ERROR", "SEVERE"}:
        return "HIGH"
    if normalized in {"WARN", "WARNING"}:
        return "MEDIUM"
    if normalized in {"DEBUG", "TRACE"}:
        return "LOW"
    return "INFO"


def _classify(event_name: str | None, outcome_value: Any, status: int | None,
              severity: str) -> tuple[str, str, str]:
    lowered = (event_name or "").lower()
    outcome_text = str(outcome_value or "").lower()
    if any(word in lowered for word in ("login", "authentication", "sign_in")):
        if outcome_text in {"failure", "failed", "denied", "error"}:
            return "auth_failure", "failure", max_severity(severity, "MEDIUM")
        if outcome_text in {"success", "succeeded", "allowed"}:
            return "auth_success", "success", severity
    if status in {401, 403}:
        return "web_access_denied", "failure", max_severity(severity, "MEDIUM")
    if status is not None and status >= 500:
        return "web_server_error", "failure", max_severity(severity, "HIGH")
    if severity in {"HIGH", "CRITICAL"}:
        return "application_error", "failure", severity
    return "otel_log", "unknown", severity


def max_severity(left: str, right: str) -> str:
    order = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    return left if order[left] >= order[right] else right


def _integer(value: Any, field: str, minimum: int, maximum: int) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not re.fullmatch(r"\d{1,20}", str(value)):
        raise ValidationError(f"OpenTelemetry {field} must be an integer")
    parsed = int(value)
    if not minimum <= parsed <= maximum:
        raise ValidationError(f"OpenTelemetry {field} is outside its supported range")
    return parsed


def _identifier(value: Any, field: str, length: int) -> str | None:
    if value is None or value == "":
        return None
    result = clean_text(value, field, length, length)
    if not re.fullmatch(rf"[a-fA-F0-9]{{{length}}}", result):
        raise ValidationError(f"OpenTelemetry {field} must be {length} hexadecimal characters")
    return result.lower()


def _address(value: Any, field: str) -> tuple[str | None, str | None]:
    if value is None:
        return None, None
    if not isinstance(value, str):
        raise ValidationError(f"OpenTelemetry {field} must be an IP address")
    try:
        return str(ipaddress.ip_address(value)), None
    except ValueError:
        if re.fullmatch(r"\d+(?:\.\d+){3}", value) or ":" in value:
            raise ValidationError(f"OpenTelemetry {field} contains a malformed IP address")
        return None, clean_text(value, field, 253, 1)


def _safe_path(value: Any) -> str | None:
    if value is None:
        return None
    path = clean_text(value, "url.path", 2_048, 0)
    try:
        parsed = urlsplit(path)
    except ValueError as error:
        raise ValidationError("OpenTelemetry url.path is malformed") from error
    return (parsed.path or "/")[:1_024]


def _optional_text(value: Any, field: str, maximum: int) -> str | None:
    if value is None or value == "":
        return None
    return clean_text(value, field, maximum, 1)
