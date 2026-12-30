"""Apache combined access-log parsing with privacy-preserving URL handling."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit
from typing import Any

from .validation import ValidationError, event_time


MAX_APACHE_BYTES = 16_384
_COMBINED_PREFIX = re.compile(r"^\S{1,255}\s+\S{1,128}\s+\S{1,128}\s+\[")
_COMBINED = re.compile(
    r'^(?P<remote>\S{1,255})\s+(?P<ident>\S{1,128})\s+(?P<user>\S{1,128})\s+'
    r'\[(?P<timestamp>[^\]\r\n]{1,64})\]\s+"(?P<request>[^"\r\n]{1,2048})"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)\s+"(?P<referer>(?:\\.|[^"\r\n]){0,4096})"\s+'
    r'"(?P<agent>(?:\\.|[^"\r\n]){0,4096})"$'
)
_REQUEST = re.compile(
    r"^(?P<method>[A-Z!#$%&'*+.^_`|~0-9-]{1,16})\s+"
    r"(?P<target>\S{1,2048})\s+(?P<protocol>HTTP/\d(?:\.\d)?)$"
)


def looks_like_apache_combined(line: str) -> bool:
    return isinstance(line, str) and bool(_COMBINED_PREFIX.match(line))


def parse_apache_combined(line: str, source_id: str = "source-synthetic") -> dict[str, Any]:
    """Parse Apache's documented combined fields without retaining URL queries."""
    if not isinstance(line, str):
        raise ValidationError("Apache combined record must be text")
    try:
        byte_length = len(line.encode("utf-8", errors="strict"))
    except UnicodeEncodeError as error:
        raise ValidationError("Apache record must contain valid Unicode") from error
    if not line or byte_length > MAX_APACHE_BYTES:
        raise ValidationError("Apache combined record exceeds the supported size")
    if any(ord(character) < 32 and character != "\t" for character in line):
        raise ValidationError("Apache combined record contains a control character")
    match = _COMBINED.fullmatch(line)
    if not match:
        raise ValidationError("Apache record does not match the supported combined format")
    fields = match.groupdict()
    request_match = _REQUEST.fullmatch(fields["request"])
    if not request_match:
        raise ValidationError("Apache request line has an invalid method, target, or protocol")
    request = request_match.groupdict()
    timestamp = _timestamp(fields["timestamp"])
    status = int(fields["status"])
    if not 100 <= status <= 599:
        raise ValidationError("Apache response status must be between 100 and 599")
    if fields["bytes"] != "-" and len(fields["bytes"]) > 19:
        raise ValidationError("Apache response byte count exceeds the supported range")
    response_bytes = None if fields["bytes"] == "-" else int(fields["bytes"])
    if response_bytes is not None and response_bytes > 2**63 - 1:
        raise ValidationError("Apache response byte count exceeds the supported range")
    source_ip = _remote_ip(fields["remote"])
    path = _safe_url_path(request["target"])
    referer = _safe_url_path(_unescape(fields["referer"]))
    user_agent = _safe_text(_unescape(fields["agent"]), 512)
    actor_value = fields["user"]
    actor = None if actor_value == "-" else _safe_text(actor_value, 128)
    if status in {401, 403, 429}:
        event_type, outcome, severity = "web_access_denied", "blocked", "MEDIUM"
    elif status >= 500:
        event_type, outcome, severity = "web_server_error", "failure", "HIGH"
    elif status < 400:
        event_type, outcome, severity = "web_request", "success", "INFO"
    else:
        event_type, outcome, severity = "web_request", "unknown", "LOW"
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
            "remote_host": fields["remote"][:255],
            "remote_ident": None if fields["ident"] == "-" else fields["ident"][:128],
            "http_method": request["method"],
            "request_path": path,
            "http_protocol": request["protocol"],
            "response_status": status,
            "response_bytes": response_bytes,
            "referer": referer,
            "user_agent": user_agent,
        },
    }


def _timestamp(value: str) -> str:
    try:
        parsed = datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError as error:
        raise ValidationError("Apache timestamp must use day/month/year, time, and timezone") from error
    return event_time(parsed.astimezone(timezone.utc).isoformat())


def _remote_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as error:
        if re.fullmatch(r"\d+(?:\.\d+){3}", value) or ":" in value:
            raise ValidationError("Apache remote address is malformed") from error
        return None


def _safe_url_path(value: str) -> str | None:
    if value == "-":
        return None
    if value == "*":
        return value
    try:
        parsed = urlsplit(value)
    except ValueError as error:
        raise ValidationError("Apache URL field is malformed") from error
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return _safe_text(path, 1_024)


def _unescape(value: str) -> str:
    output: list[str] = []
    cursor = 0
    while cursor < len(value):
        if value[cursor] == "\\" and cursor + 1 < len(value):
            output.append(value[cursor + 1])
            cursor += 2
        else:
            output.append(value[cursor])
            cursor += 1
    return "".join(output)


def _safe_text(value: str, maximum: int) -> str:
    cleaned = "".join(" " if ord(character) < 32 else character for character in value)
    return cleaned.strip()[:maximum]
