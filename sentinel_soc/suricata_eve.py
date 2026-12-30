"""Suricata EVE JSON mapping for passive defensive network monitoring."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from .validation import ValidationError, bounded_json, clean_text, event_time, ip_address


_EVENT_TYPES = {"alert", "anomaly", "dns", "fileinfo", "flow", "http", "stats", "tls"}


def is_suricata_event(record: Any) -> bool:
    return isinstance(record, dict) and record.get("event_type") in _EVENT_TYPES \
        and isinstance(record.get("timestamp"), str)


def parse_suricata_event(record: Any, source_id: str = "source-synthetic") -> dict[str, Any]:
    """Normalize an EVE JSON alert or sensor observation without executing it."""
    if not isinstance(record, dict):
        raise ValidationError("Suricata EVE event must be a JSON object")
    bounded_json(record)
    event_kind = record.get("event_type")
    if not isinstance(event_kind, str) or event_kind not in _EVENT_TYPES:
        raise ValidationError("Suricata EVE event_type is unsupported")
    occurred_at = event_time(record.get("timestamp"))
    source_ip = ip_address(record.get("src_ip"), "src_ip")
    destination_ip = ip_address(record.get("dest_ip"), "dest_ip")
    source_port = _port(record.get("src_port"), "src_port")
    destination_port = _port(record.get("dest_port"), "dest_port")
    alert = record.get("alert", {})
    if alert is None:
        alert = {}
    if not isinstance(alert, dict):
        raise ValidationError("Suricata alert details must be a JSON object")
    action = _optional_text(alert.get("action"), "alert.action", 32)
    signature = _optional_text(alert.get("signature"), "alert.signature", 512)
    category = _optional_text(alert.get("category"), "alert.category", 256)
    signature_id = _optional_integer(alert.get("signature_id"), "alert.signature_id", 0, 2**31 - 1)
    revision = _optional_integer(alert.get("rev"), "alert.rev", 0, 2**31 - 1)
    alert_severity = _optional_integer(alert.get("severity"), "alert.severity", 0, 255)
    if event_kind == "alert" and not signature:
        raise ValidationError("Suricata alert must contain a signature")
    event_type, outcome, severity = _classify(event_kind, action, signature, alert_severity)
    protocol = _optional_text(record.get("proto"), "proto", 32)
    app_protocol = _optional_text(record.get("app_proto"), "app_proto", 64)
    event_id = _optional_text(record.get("event_id"), "event_id", 128)
    flow_id = _optional_integer(record.get("flow_id"), "flow_id", 0, 2**63 - 1)
    http = _sanitize_http(record.get("http"))
    if event_kind == "http" and http.get("status") is not None:
        event_type, outcome, severity = _classify_http_status(http["status"])
    dns = _sanitize_dns(record.get("dns"))
    tls = _sanitize_tls(record.get("tls"))
    flow = _sanitize_flow(record.get("flow"))
    return {
        "source_id": source_id,
        "occurred_at": occurred_at,
        "event_type": event_type,
        "severity": severity,
        "actor": None,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "outcome": outcome,
        "country": None,
        "attributes": {
            "sensor": "suricata",
            "eve_event_type": event_kind,
            "event_id": event_id,
            "flow_id": flow_id,
            "source_port": source_port,
            "destination_port": destination_port,
            "protocol": protocol,
            "app_protocol": app_protocol,
            "alert": {
                "action": action,
                "signature": signature,
                "category": category,
                "signature_id": signature_id,
                "revision": revision,
                "severity": alert_severity,
            } if event_kind == "alert" else {},
            "http": http,
            "dns": dns,
            "tls": tls,
            "flow": flow,
        },
    }


def _classify(event_kind: str, action: str | None, signature: str | None,
              severity_code: int | None) -> tuple[str, str, str]:
    if event_kind == "alert":
        lowered = (signature or "").lower()
        outcome = _normalize_action(action)
        if any(term in lowered for term in ("malware", "ransomware", "trojan", "virus")):
            event_type = "malware_detected"
        else:
            event_type = "network_blocked" if outcome == "blocked" else "network_alert"
        severity = {1: "HIGH", 2: "MEDIUM", 3: "LOW"}.get(severity_code, "INFO")
        if outcome == "blocked" and severity == "INFO":
            severity = "MEDIUM"
        return event_type, outcome, severity
    mapping = {
        "anomaly": "network_anomaly", "dns": "dns_observation", "fileinfo": "file_observation",
        "flow": "network_flow", "http": "web_request", "stats": "sensor_stats", "tls": "tls_observation",
    }
    return mapping[event_kind], "unknown", "INFO"


def _normalize_action(value: str | None) -> str:
    normalized = (value or "").lower()
    if normalized in {"blocked", "drop", "dropped", "reject", "rejected"}:
        return "blocked"
    if normalized in {"allowed", "allow", "passed"}:
        return "allowed"
    return "unknown"


def _classify_http_status(status: int) -> tuple[str, str, str]:
    if status in {401, 403}:
        return "web_access_denied", "failure", "MEDIUM"
    if status >= 500:
        return "web_server_error", "failure", "HIGH"
    if status >= 400:
        return "web_request", "failure", "LOW"
    return "web_request", "success", "INFO"


def _sanitize_http(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValidationError("Suricata HTTP details must be a JSON object")
    url = _optional_text(value.get("url"), "http.url", 2_048)
    safe_url = _safe_path(url) if url else None
    return {
        "hostname": _optional_text(value.get("hostname"), "http.hostname", 253),
        "url_path": safe_url,
        "method": _optional_text(value.get("http_method"), "http.http_method", 16),
        "protocol": _optional_text(value.get("protocol"), "http.protocol", 32),
        "status": _optional_integer(value.get("status"), "http.status", 100, 599),
        "user_agent": _optional_text(value.get("http_user_agent"), "http.http_user_agent", 512),
    }


def _sanitize_dns(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValidationError("Suricata DNS details must be a JSON object")
    return {
        "query": _optional_text(value.get("rrname"), "dns.rrname", 253),
        "record_type": _optional_text(value.get("rrtype"), "dns.rrtype", 32),
        "rcode": _optional_text(value.get("rcode"), "dns.rcode", 32),
    }


def _sanitize_tls(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValidationError("Suricata TLS details must be a JSON object")
    return {
        "sni": _optional_text(value.get("sni"), "tls.sni", 253),
        "version": _optional_text(value.get("version"), "tls.version", 64),
        "subject": _optional_text(value.get("subject"), "tls.subject", 512),
    }


def _sanitize_flow(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValidationError("Suricata flow details must be a JSON object")
    return {
        "packets_to_server": _optional_integer(value.get("pkts_toserver"), "flow.pkts_toserver", 0, 2**63 - 1),
        "packets_to_client": _optional_integer(value.get("pkts_toclient"), "flow.pkts_toclient", 0, 2**63 - 1),
        "bytes_to_server": _optional_integer(value.get("bytes_toserver"), "flow.bytes_toserver", 0, 2**63 - 1),
        "bytes_to_client": _optional_integer(value.get("bytes_toclient"), "flow.bytes_toclient", 0, 2**63 - 1),
    }


def _safe_path(value: str) -> str:
    try:
        parsed = urlsplit(value)
    except ValueError as error:
        raise ValidationError("Suricata HTTP URL is malformed") from error
    path = parsed.path or "/"
    return path[:1_024]


def _port(value: Any, field: str) -> int | None:
    return _optional_integer(value, field, 0, 65_535)


def _optional_integer(value: Any, field: str, minimum: int, maximum: int) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValidationError(f"{field} must be an integer between {minimum} and {maximum}")
    return value


def _optional_text(value: Any, field: str, maximum: int) -> str | None:
    if value is None or value == "":
        return None
    return re.sub(r"[\x00-\x1f\x7f]", " ", clean_text(value, field, maximum, 1))
