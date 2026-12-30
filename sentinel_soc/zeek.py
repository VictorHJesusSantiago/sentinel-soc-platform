"""Zeek JSON network log parsing for passive defensive telemetry."""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from .validation import ValidationError, bounded_json, clean_text, event_time, ip_address


_SUPPORTED_PATHS = {"conn", "dns", "http", "ssl", "tls", "notice", "weird", "files"}


def is_zeek_record(record: Any) -> bool:
    return isinstance(record, dict) and record.get("_path", record.get("path")) in _SUPPORTED_PATHS


def parse_zeek_record(record: Any, source_id: str = "source-synthetic") -> dict[str, Any]:
    """Normalize one Zeek JSON record and keep only useful bounded fields."""
    if not isinstance(record, dict):
        raise ValidationError("Zeek log record must be a JSON object")
    bounded_json(record)
    path = record.get("_path", record.get("path"))
    if not isinstance(path, str) or path not in _SUPPORTED_PATHS:
        raise ValidationError("Zeek log path is unsupported")
    occurred_at = _epoch_timestamp(record.get("ts"))
    origin = _optional_ip(record.get("id.orig_h"), "id.orig_h")
    responder = _optional_ip(record.get("id.resp_h"), "id.resp_h")
    origin_port = _port(record.get("id.orig_p"), "id.orig_p")
    responder_port = _port(record.get("id.resp_p"), "id.resp_p")
    conn_state = _optional_text(record.get("conn_state"), "conn_state", 16)
    http_status = _optional_integer(record.get("status_code"), "status_code", 100, 599)
    query = _optional_text(record.get("query"), "query", 253)
    host = _optional_text(record.get("host"), "host", 253)
    uri = _safe_path(_optional_text(record.get("uri"), "uri", 2_048))
    method = _optional_text(record.get("method"), "method", 16)
    event_type, outcome, severity = _classify(path, conn_state, http_status)
    if path == "notice":
        severity = "HIGH"
    elif path == "weird":
        severity = "MEDIUM"
    attributes = {
        "sensor": "zeek",
        "log_path": path,
        "uid": _optional_text(record.get("uid"), "uid", 128),
        "protocol": _optional_text(record.get("proto"), "proto", 32),
        "service": _optional_text(record.get("service"), "service", 64),
        "connection_state": conn_state,
        "duration_seconds": _optional_number(record.get("duration"), "duration"),
        "origin_port": origin_port,
        "responder_port": responder_port,
        "origin_bytes": _optional_integer(record.get("orig_bytes"), "orig_bytes", 0, 2**63 - 1),
        "responder_bytes": _optional_integer(record.get("resp_bytes"), "resp_bytes", 0, 2**63 - 1),
        "origin_packets": _optional_integer(record.get("orig_pkts"), "orig_pkts", 0, 2**63 - 1),
        "responder_packets": _optional_integer(record.get("resp_pkts"), "resp_pkts", 0, 2**63 - 1),
        "query": query,
        "query_type": _optional_text(record.get("qtype_name"), "qtype_name", 32),
        "tls_server_name": _optional_text(record.get("server_name"), "server_name", 253),
        "host": host,
        "http_method": method,
        "http_path": uri,
        "http_status": http_status,
        "notice": _optional_text(record.get("note"), "note", 128),
        "message": _optional_text(record.get("msg"), "msg", 512),
        "weird_name": _optional_text(record.get("name"), "name", 128) if path == "weird" else None,
        "history": _optional_text(record.get("history"), "history", 128),
    }
    return {
        "source_id": source_id,
        "occurred_at": occurred_at,
        "event_type": event_type,
        "severity": severity,
        "actor": None,
        "source_ip": origin,
        "destination_ip": responder,
        "outcome": outcome,
        "country": None,
        "attributes": attributes,
    }


def _classify(path: str, state: str | None, status: int | None) -> tuple[str, str, str]:
    if path == "conn":
        if state == "REJ":
            return "network_connection_rejected", "blocked", "MEDIUM"
        return "network_connection", "unknown", "INFO"
    if path == "dns":
        return "dns_observation", "unknown", "INFO"
    if path == "http":
        if status in {401, 403}:
            return "web_access_denied", "failure", "MEDIUM"
        if status is not None and status >= 500:
            return "web_server_error", "failure", "HIGH"
        if status is not None and status >= 400:
            return "web_request", "failure", "LOW"
        return "web_request", "success" if status is not None else "unknown", "INFO"
    if path in {"ssl", "tls"}:
        return "tls_observation", "unknown", "INFO"
    if path == "notice":
        return "network_notice", "unknown", "HIGH"
    if path == "weird":
        return "network_anomaly", "unknown", "MEDIUM"
    return "network_file_observation", "unknown", "INFO"


def _epoch_timestamp(value: Any) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ValidationError("Zeek ts must be an epoch timestamp")
    try:
        seconds = float(value)
    except (ValueError, OverflowError) as error:
        raise ValidationError("Zeek ts must be an epoch timestamp") from error
    if not math.isfinite(seconds) or not 946_684_800 <= seconds <= 4_102_444_800:
        raise ValidationError("Zeek ts is outside the supported range")
    try:
        timestamp = datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="microseconds")
    except (OverflowError, OSError, ValueError) as error:
        raise ValidationError("Zeek ts is outside the supported range") from error
    return event_time(timestamp)


def _optional_ip(value: Any, field: str) -> str | None:
    if value is None or value == "-" or value == "":
        return None
    return ip_address(value, field)


def _port(value: Any, field: str) -> int | None:
    return _optional_integer(value, field, 0, 65_535)


def _optional_integer(value: Any, field: str, minimum: int, maximum: int) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValidationError(f"{field} must be an integer between {minimum} and {maximum}")
    return value


def _optional_number(value: Any, field: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (float, int)):
        raise ValidationError(f"{field} must be a finite number")
    number = float(value)
    if not math.isfinite(number) or not 0 <= number <= 31_536_000:
        raise ValidationError(f"{field} must be a finite non-negative duration")
    return number


def _optional_text(value: Any, field: str, maximum: int) -> str | None:
    if value is None or value == "" or value == "-":
        return None
    return clean_text(value, field, maximum, 1)


def _safe_path(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        parsed = urlsplit(value)
    except ValueError as error:
        raise ValidationError("Zeek HTTP uri is malformed") from error
    return (parsed.path or "/")[:1_024]
