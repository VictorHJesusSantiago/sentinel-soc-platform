"""Open Cybersecurity Schema Framework event normalization."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any

from .validation import ValidationError, bounded_json, clean_text, event_time


_SEVERITY = {0: "INFO", 1: "INFO", 2: "LOW", 3: "MEDIUM", 4: "HIGH", 5: "CRITICAL", 6: "CRITICAL", 99: "INFO"}


def is_ocsf_record(record: Any) -> bool:
    return isinstance(record, dict) and all(key in record for key in ("class_uid", "category_uid", "metadata"))


def parse_ocsf_record(record: Any, source_id: str = "source-synthetic") -> dict[str, Any]:
    """Map a bounded OCSF Base Event into the platform's common event model."""
    if not isinstance(record, dict):
        raise ValidationError("OCSF record must be a JSON object")
    bounded_json(record)
    class_uid = _integer(record.get("class_uid"), "class_uid", 1, 2**31 - 1)
    category_uid = _integer(record.get("category_uid"), "category_uid", 0, 2**31 - 1)
    activity_id = _integer(record.get("activity_id"), "activity_id", 0, 2**31 - 1)
    type_uid = _integer(record.get("type_uid"), "type_uid", 0, 2**63 - 1)
    if type_uid != class_uid * 100 + activity_id:
        raise ValidationError("OCSF type_uid must equal class_uid multiplied by 100 plus activity_id")
    severity_id = _integer(record.get("severity_id"), "severity_id", 0, 99)
    status_id = _integer(record.get("status_id", 0), "status_id", 0, 99)
    occurred_at = _epoch_milliseconds(record.get("time"))
    metadata = record.get("metadata")
    if not isinstance(metadata, dict):
        raise ValidationError("OCSF metadata must be an object")
    product = metadata.get("product")
    if not isinstance(product, dict):
        raise ValidationError("OCSF metadata.product must be an object")
    product_name = _text(product.get("name"), "metadata.product.name", 128)
    product_version = _optional_text(product.get("version"), "metadata.product.version", 64)
    schema_version = _text(metadata.get("version"), "metadata.version", 32)
    class_name = _optional_text(record.get("class_name"), "class_name", 128)
    category_name = _optional_text(record.get("category_name"), "category_name", 128)
    activity_name = _optional_text(record.get("activity_name"), "activity_name", 128)
    status = _optional_text(record.get("status"), "status", 64)
    actor = _object(record.get("actor", {}), "actor")
    user = _object(actor.get("user", {}), "actor.user")
    username = _optional_text(user.get("name"), "actor.user.name", 256)
    if username is None:
        username = _optional_text(user.get("uid"), "actor.user.uid", 256)
    source_endpoint = _object(record.get("src_endpoint", {}), "src_endpoint")
    destination_endpoint = _object(record.get("dst_endpoint", {}), "dst_endpoint")
    source_ip, source_label = _endpoint_address(source_endpoint)
    destination_ip, destination_label = _endpoint_address(destination_endpoint)
    source_port = _port(source_endpoint.get("port"), "src_endpoint.port")
    destination_port = _port(destination_endpoint.get("port"), "dst_endpoint.port")
    connection = _object(record.get("connection_info", {}), "connection_info")
    event_type, outcome = _classify(class_name, category_name, activity_name, status_id, status)
    message = _optional_text(record.get("message"), "message", 1_024)
    return {
        "source_id": source_id,
        "occurred_at": occurred_at,
        "event_type": event_type,
        "severity": _SEVERITY[severity_id],
        "actor": username[:128] if username else None,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "outcome": outcome,
        "country": None,
        "attributes": {
            "event_source": "ocsf",
            "schema_version": schema_version,
            "product_name": product_name,
            "product_version": product_version,
            "class_uid": class_uid,
            "class_name": class_name,
            "category_uid": category_uid,
            "category_name": category_name,
            "activity_id": activity_id,
            "activity_name": activity_name,
            "type_uid": type_uid,
            "event_uid": _optional_text(record.get("metadata", {}).get("uid"), "metadata.uid", 128),
            "severity_id": severity_id,
            "status_id": status_id,
            "status": status,
            "message": message,
            "source_address_label": source_label,
            "destination_address_label": destination_label,
            "source_port": source_port,
            "destination_port": destination_port,
            "protocol": _optional_text(connection.get("protocol_name"), "connection_info.protocol_name", 32),
        },
    }


def _classify(class_name: str | None, category_name: str | None, activity_name: str | None,
              status_id: int, status: str | None) -> tuple[str, str]:
    class_key = re.sub(r"[^a-z0-9]+", "_", (class_name or "").lower()).strip("_")
    category_key = re.sub(r"[^a-z0-9]+", "_", (category_name or "").lower()).strip("_")
    activity_key = (activity_name or "").lower()
    outcome = {1: "success", 2: "failure", 0: "unknown", 99: "unknown"}.get(status_id, "unknown")
    if "authentication" in class_key and status_id == 2:
        return "auth_failure", "failure"
    if "authentication" in class_key and status_id == 1:
        return "auth_success", "success"
    if "finding" in class_key or "detection" in category_key:
        return "security_finding", outcome
    if "malware" in class_key:
        return "malware_detected", outcome
    if "account_change" in class_key or "create" in activity_key and "account" in class_key:
        return "identity_change", outcome
    if class_key:
        return "ocsf_" + class_key[:48], outcome
    safe_status = re.sub(r"[^a-z0-9]+", "_", (status or "").lower()).strip("_")
    return "ocsf_event" if not safe_status else "ocsf_" + safe_status[:48], outcome


def _epoch_milliseconds(value: Any) -> str:
    if isinstance(value, bool) or not isinstance(value, int) or not 946_684_800_000 <= value <= 4_102_444_800_000:
        raise ValidationError("OCSF time must be epoch milliseconds in the supported range")
    try:
        timestamp = datetime.fromtimestamp(value / 1_000, timezone.utc).isoformat(timespec="milliseconds")
    except (OverflowError, OSError, ValueError) as error:
        raise ValidationError("OCSF time is outside the supported range") from error
    return event_time(timestamp)


def _endpoint_address(endpoint: dict[str, Any]) -> tuple[str | None, str | None]:
    value = endpoint.get("ip") or endpoint.get("address")
    if value is None or value == "":
        return None, _optional_text(endpoint.get("hostname"), "endpoint.hostname", 253)
    text = clean_text(value, "endpoint.ip", 253, 1)
    try:
        return str(ipaddress.ip_address(text)), None
    except ValueError:
        if re.fullmatch(r"\d+(?:\.\d+){3}", text) or ":" in text:
            raise ValidationError("OCSF endpoint IP address is malformed")
        return None, text


def _integer(value: Any, field: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValidationError(f"OCSF {field} must be an integer in its supported range")
    return value


def _port(value: Any, field: str) -> int | None:
    if value is None:
        return None
    return _integer(value, field, 0, 65_535)


def _object(value: Any, field: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValidationError(f"OCSF {field} must be an object")
    return value


def _text(value: Any, field: str, maximum: int) -> str:
    return clean_text(value, f"OCSF {field}", maximum, 1)


def _optional_text(value: Any, field: str, maximum: int) -> str | None:
    if value is None or value == "":
        return None
    return clean_text(value, f"OCSF {field}", maximum, 1)
