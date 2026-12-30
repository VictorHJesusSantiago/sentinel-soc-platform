"""Synthetic connector parsing and common event normalization."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from typing import Any

from .apache import looks_like_apache_combined, parse_apache_combined
from .azure_activity import is_azure_activity_record, parse_azure_activity_record
from .cef import parse_cef
from .cloudtrail import is_cloudtrail_record, parse_cloudtrail
from .gcp_audit import is_gcp_audit_record, parse_gcp_audit_record
from .leef import parse_leef
from .kubernetes_audit import is_kubernetes_audit_event, parse_kubernetes_audit
from .opentelemetry import is_opentelemetry_record, parse_opentelemetry_record
from .ocsf import is_ocsf_record, parse_ocsf_record
from .rfc5424 import parse_rfc5424
from .suricata_eve import is_suricata_event, parse_suricata_event
from .windows_event import looks_like_windows_event_xml, parse_windows_event_xml
from .zeek import is_zeek_record, parse_zeek_record
from .sanitize import redact_object, redact_text
from .util import canonical_json
from .validation import ValidationError, bounded_json, event_time, identifier, ip_address, label, severity


SYSLOG = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<clock>\d{2}:\d{2}:\d{2})\s+(?P<host>[A-Za-z0-9._-]{1,128})\s+"
    r"(?P<app>[A-Za-z0-9._/-]{1,80}):\s*(?P<message>.{1,4096})$"
)


@dataclass(frozen=True, slots=True)
class NormalizedEvent:
    source_id: str
    occurred_at: str
    event_type: str
    severity: str
    actor: str | None
    source_ip: str | None
    destination_ip: str | None
    outcome: str | None
    country: str | None
    raw: dict[str, Any]
    normalized: dict[str, Any]
    fingerprint: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_connector_record(record: Any, source_id: str) -> NormalizedEvent:
    if isinstance(record, str):
        if record.lstrip().startswith("CEF:"):
            parsed = parse_cef(record, source_id)
        elif record.lstrip().startswith("LEEF:"):
            parsed = parse_leef(record, source_id)
        elif looks_like_apache_combined(record):
            parsed = parse_apache_combined(record, source_id)
        elif looks_like_windows_event_xml(record):
            parsed = parse_windows_event_xml(record, source_id)
        elif re.match(r"^<\d{1,3}>[1-9]\d{0,2} ", record):
            parsed = parse_rfc5424(record, source_id)
        else:
            parsed = parse_syslog(record, source_id)
    elif is_cloudtrail_record(record):
        parsed = parse_cloudtrail(record, source_id)
    elif is_kubernetes_audit_event(record):
        parsed = parse_kubernetes_audit(record, source_id)
    elif is_suricata_event(record):
        parsed = parse_suricata_event(record, source_id)
    elif is_zeek_record(record):
        parsed = parse_zeek_record(record, source_id)
    elif is_opentelemetry_record(record):
        parsed = parse_opentelemetry_record(record, source_id)
    elif is_gcp_audit_record(record):
        parsed = parse_gcp_audit_record(record, source_id)
    elif is_azure_activity_record(record):
        parsed = parse_azure_activity_record(record, source_id)
    elif is_ocsf_record(record):
        parsed = parse_ocsf_record(record, source_id)
    else:
        parsed = record
    if not isinstance(parsed, dict):
        raise ValidationError("connector record must be a JSON object or a supported syslog line")
    bounded_json(parsed)
    source = identifier(parsed.get("source_id", source_id), "source_id")
    occurred = event_time(parsed.get("occurred_at"))
    kind = label(parsed.get("event_type"), "event_type").lower()
    if not re.fullmatch(r"[a-z][a-z0-9_.-]{1,63}", kind):
        raise ValidationError("event_type must use lowercase letters, digits, dot, underscore or dash")
    level = severity(parsed.get("severity", "INFO"))
    actor_value = parsed.get("actor")
    actor = redact_text(label(actor_value, "actor"), 128) if actor_value is not None else None
    src = ip_address(parsed.get("source_ip"), "source_ip")
    dst = ip_address(parsed.get("destination_ip"), "destination_ip")
    outcome_value = parsed.get("outcome")
    outcome = label(outcome_value, "outcome").lower() if outcome_value is not None else None
    if outcome and outcome not in {"success", "failure", "blocked", "allowed", "unknown"}:
        raise ValidationError("outcome must be success, failure, blocked, allowed or unknown")
    country_value = parsed.get("country")
    country = label(country_value, "country").upper() if country_value is not None else None
    if country and not re.fullmatch(r"[A-Z]{2,3}", country):
        raise ValidationError("country must be an ISO-like two or three letter code")
    raw = redact_object(parsed)
    normalized = {
        "source_id": source,
        "occurred_at": occurred,
        "event_type": kind,
        "severity": level,
        "actor": actor,
        "source_ip": src,
        "destination_ip": dst,
        "outcome": outcome,
        "country": country,
        "attributes": _safe_attributes(parsed.get("attributes", {})),
    }
    fingerprint = hashlib.sha256(canonical_json(normalized).encode("utf-8")).hexdigest()
    return NormalizedEvent(source, occurred, kind, level, actor, src, dst, outcome, country,
                           raw, normalized, fingerprint)


def parse_json_lines(text: str, source_id: str, maximum_records: int) -> list[NormalizedEvent]:
    if len(text) > 4_000_000:
        raise ValidationError("connector feed is larger than the supported limit")
    events: list[NormalizedEvent] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        if len(events) >= maximum_records:
            raise ValidationError("connector feed contains more events than the batch limit")
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValidationError(f"line {line_number} does not contain valid JSON") from error
        events.append(parse_connector_record(parsed, source_id))
    return events


def parse_syslog(line: str, source_id: str = "source-synthetic") -> dict[str, Any]:
    if not isinstance(line, str) or len(line) > 5000:
        raise ValidationError("syslog line exceeds the supported size")
    match = SYSLOG.fullmatch(line.strip())
    if not match:
        raise ValidationError("syslog line does not match the supported RFC3164-like format")
    groups = match.groupdict()
    message = groups["message"]
    event_type = "system_message"
    outcome = "unknown"
    if "failed password" in message.lower() or "authentication failure" in message.lower():
        event_type, outcome = "auth_failure", "failure"
    elif "accepted password" in message.lower() or "login success" in message.lower():
        event_type, outcome = "auth_success", "success"
    actor_match = re.search(r"\b(?:user|for)\s+([A-Za-z0-9._-]{2,64})", message, re.I)
    ip_match = re.search(r"\b(?:from|src=)\s*(\d{1,3}(?:\.\d{1,3}){3})", message, re.I)
    return {
        "source_id": source_id,
        "occurred_at": _syslog_timestamp(groups["month"], groups["day"], groups["clock"]),
        "event_type": event_type,
        "severity": "MEDIUM" if outcome == "failure" else "INFO",
        "actor": actor_match.group(1) if actor_match else groups["app"],
        "source_ip": ip_match.group(1) if ip_match else None,
        "destination_ip": None,
        "outcome": outcome,
        "country": None,
        "attributes": {"host": groups["host"], "message": message[:1000]},
    }


def _safe_attributes(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValidationError("attributes must be a JSON object")
    safe = redact_object(value)
    return {str(key)[:128]: child for key, child in list(safe.items())[:100]}


def _syslog_timestamp(month: str, day: str, clock: str) -> str:
    from datetime import datetime, timezone

    month_numbers = {name: index for index, name in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"),
        start=1,
    )}
    now = datetime.now(timezone.utc)
    try:
        result = datetime.strptime(
            f"{now.year} {month_numbers[month]} {int(day)} {clock}", "%Y %m %d %H:%M:%S"
        ).replace(tzinfo=timezone.utc)
    except (ValueError, KeyError) as error:
        raise ValidationError("syslog date is invalid") from error
    if result > now.replace(day=max(1, now.day)):
        result = result.replace(year=result.year - 1)
    return result.isoformat(timespec="seconds")
