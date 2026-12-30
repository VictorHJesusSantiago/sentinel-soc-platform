"""Bounded RFC 5424 syslog message parser for local defensive ingestion."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .util import now_utc
from .validation import ValidationError, event_time


MAX_MESSAGE_BYTES = 5_000
MAX_STRUCTURED_ELEMENTS = 24
MAX_PARAMETERS_PER_ELEMENT = 64
MAX_PARAMETER_VALUE = 2_048
_PRI_VERSION = re.compile(r"^<(?P<pri>\d{1,3})>(?P<version>[1-9]\d{0,2})$")
_IP_CANDIDATE = re.compile(r"(?<![A-Za-z0-9])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f:]{3,39})(?![A-Za-z0-9])")
_ACTOR = re.compile(r"\b(?:user|account|for)\s*[=:]?\s*([A-Za-z0-9_.@/-]{1,128})", re.I)


def parse_rfc5424(line: str, source_id: str = "source-synthetic") -> dict[str, Any]:
    """Parse the RFC 5424 header, structured data, and bounded message text."""
    if not isinstance(line, str):
        raise ValidationError("RFC 5424 record must be text")
    try:
        byte_length = len(line.encode("utf-8", errors="strict"))
    except UnicodeEncodeError as error:
        raise ValidationError("RFC 5424 record must contain valid Unicode") from error
    if not line or byte_length > MAX_MESSAGE_BYTES:
        raise ValidationError("RFC 5424 record exceeds the supported size")
    if "\x00" in line or "\r" in line or "\n" in line:
        raise ValidationError("RFC 5424 record must contain exactly one safe message")
    fields = line.split(" ", 6)
    if len(fields) != 7 or any(not value for value in fields[:6]):
        raise ValidationError("RFC 5424 header must contain six single-space fields")
    priority, version = _parse_priority_version(fields[0])
    timestamp = _timestamp(fields[1])
    host = _header_token(fields[2], "hostname", 255)
    app = _header_token(fields[3], "app name", 48)
    process = _header_token(fields[4], "process id", 128)
    message_id = _header_token(fields[5], "message id", 32)
    structured, message = _parse_structured_data(fields[6])
    if message.startswith("\ufeff"):
        message = message[1:]
    message = _safe_message(message)
    event_type, outcome = _classify_message(message, structured)
    actor = _structured_value(structured, "user", "username", "suser", "account")
    if actor is None:
        actor_match = _ACTOR.search(message)
        actor = actor_match.group(1) if actor_match else _none_if_nil(app)
    source_ip = _structured_value(structured, "src", "source", "source_ip", "ip")
    if source_ip is None:
        source_ip = _message_ip(message)
    destination_ip = _structured_value(structured, "dst", "destination", "destination_ip")
    country = _structured_value(structured, "country", "source_country")
    severity = _severity_name(priority % 8)
    if outcome == "failure" and severity in {"INFO", "LOW"}:
        severity = "MEDIUM"
    attributes = {
        "syslog_version": version,
        "facility_code": priority // 8,
        "severity_code": priority % 8,
        "hostname": _none_if_nil(host),
        "app_name": _none_if_nil(app),
        "process_id": _none_if_nil(process),
        "message_id": _none_if_nil(message_id),
        "timestamp_missing": fields[1] == "-",
        "structured_data": structured,
        "message": message[:2_048],
    }
    return {
        "source_id": source_id,
        "occurred_at": timestamp,
        "event_type": event_type,
        "severity": severity,
        "actor": actor,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "outcome": outcome,
        "country": country,
        "attributes": attributes,
    }


def _parse_priority_version(value: str) -> tuple[int, int]:
    match = _PRI_VERSION.fullmatch(value)
    if not match:
        raise ValidationError("RFC 5424 priority and version field is malformed")
    priority = int(match.group("pri"))
    version = int(match.group("version"))
    if priority > 191 or version > 999:
        raise ValidationError("RFC 5424 priority or version is out of range")
    return priority, version


def _header_token(value: str, label: str, maximum: int) -> str:
    if value == "-":
        return value
    if len(value) > maximum or not value:
        raise ValidationError(f"RFC 5424 {label} is empty or too long")
    if any(ord(character) < 33 or ord(character) > 126 for character in value):
        raise ValidationError(f"RFC 5424 {label} must use printable ASCII")
    if any(character in value for character in '"[]='):
        raise ValidationError(f"RFC 5424 {label} contains a reserved character")
    return value


def _timestamp(value: str) -> str:
    if value == "-":
        return now_utc()
    try:
        return event_time(value)
    except ValidationError as error:
        raise ValidationError("RFC 5424 timestamp must be valid ISO-8601 or NILVALUE") from error


def _parse_structured_data(value: str) -> tuple[dict[str, dict[str, str]], str]:
    if not value:
        raise ValidationError("RFC 5424 record is missing structured data")
    if value.startswith("-"):
        if value == "-":
            return {}, ""
        if value.startswith("- "):
            return {}, value[2:]
        raise ValidationError("RFC 5424 NILVALUE must be followed by a space or end of record")
    if not value.startswith("["):
        raise ValidationError("RFC 5424 structured data must start with an element or NILVALUE")
    elements: dict[str, dict[str, str]] = {}
    cursor = 0
    while cursor < len(value) and value[cursor] == "[":
        if len(elements) >= MAX_STRUCTURED_ELEMENTS:
            raise ValidationError("RFC 5424 record contains too many structured data elements")
        cursor += 1
        sd_id, cursor = _read_sd_token(value, cursor, {" ", "]"}, "SD-ID")
        parameters: dict[str, str] = {}
        while cursor < len(value) and value[cursor] == " ":
            cursor += 1
            if len(parameters) >= MAX_PARAMETERS_PER_ELEMENT:
                raise ValidationError("RFC 5424 element contains too many parameters")
            name, cursor = _read_sd_token(value, cursor, {"="}, "parameter name")
            if cursor >= len(value) or value[cursor] != "=":
                raise ValidationError("RFC 5424 parameter must contain an equals sign")
            cursor += 1
            if cursor >= len(value) or value[cursor] != '"':
                raise ValidationError("RFC 5424 parameter value must be quoted")
            parameter_value, cursor = _read_sd_value(value, cursor + 1)
            if name in parameters:
                raise ValidationError("RFC 5424 element repeats a parameter name")
            parameters[name] = parameter_value
        if cursor >= len(value) or value[cursor] != "]":
            raise ValidationError("RFC 5424 structured data element is not closed")
        cursor += 1
        if sd_id in elements:
            raise ValidationError("RFC 5424 record repeats a structured data identifier")
        elements[sd_id] = parameters
        if cursor < len(value) and value[cursor] not in "[ ":
            raise ValidationError("RFC 5424 structured data has an invalid separator")
    if cursor == len(value):
        return elements, ""
    if value[cursor] != " ":
        raise ValidationError("RFC 5424 message text must follow structured data with a space")
    return elements, value[cursor + 1:]


def _read_sd_token(value: str, cursor: int, delimiters: set[str], label: str) -> tuple[str, int]:
    start = cursor
    while cursor < len(value) and value[cursor] not in delimiters:
        character = value[cursor]
        if ord(character) < 33 or ord(character) > 126 or character in '"[]=':
            raise ValidationError(f"RFC 5424 {label} contains an invalid character")
        cursor += 1
    token = value[start:cursor]
    if not token or len(token) > 32:
        raise ValidationError(f"RFC 5424 {label} is empty or too long")
    return token, cursor


def _read_sd_value(value: str, cursor: int) -> tuple[str, int]:
    output: list[str] = []
    while cursor < len(value):
        character = value[cursor]
        if character == '"':
            result = "".join(output)
            if len(result) > MAX_PARAMETER_VALUE:
                raise ValidationError("RFC 5424 parameter value is too long")
            return result, cursor + 1
        if character == "\\":
            cursor += 1
            if cursor >= len(value) or value[cursor] not in '"\\]':
                raise ValidationError("RFC 5424 parameter contains an invalid escape")
            character = value[cursor]
        output.append(character)
        if len(output) > MAX_PARAMETER_VALUE:
            raise ValidationError("RFC 5424 parameter value is too long")
        cursor += 1
    raise ValidationError("RFC 5424 parameter value is not terminated")


def _safe_message(value: str) -> str:
    return "".join(" " if ord(character) < 32 and character != "\t" else character for character in value)


def _classify_message(message: str, structured: dict[str, dict[str, str]]) -> tuple[str, str]:
    searchable = " ".join([message, *[str(item) for values in structured.values() for item in values.values()]]).lower()
    if any(term in searchable for term in ("failed password", "authentication failure", "login failed", "invalid password")):
        return "auth_failure", "failure"
    if any(term in searchable for term in ("accepted password", "authentication success", "login success", "user authenticated")):
        return "auth_success", "success"
    if any(term in searchable for term in ("malware", "ransomware", "virus detected")):
        return "malware_detected", "unknown"
    if any(term in searchable for term in ("privilege change", "role granted", "administrator added")):
        return "privilege_change", "unknown"
    if any(term in searchable for term in ("blocked", "denied", "firewall drop", "policy violation")):
        return "network_blocked", "blocked"
    if any(term in searchable for term in ("allowed", "firewall accept", "policy permit")):
        return "network_allowed", "allowed"
    outcome = _structured_value(structured, "outcome", "result", "status")
    normalized = (outcome or "").lower()
    if "fail" in normalized or "deny" in normalized:
        return "security_event", "failure"
    if "success" in normalized or "allow" in normalized:
        return "security_event", "success"
    return "system_message", "unknown"


def _structured_value(structured: dict[str, dict[str, str]], *names: str) -> str | None:
    wanted = {name.lower() for name in names}
    for parameters in structured.values():
        for key, value in parameters.items():
            if key.lower() in wanted and value and value != "-":
                return value[:256]
    return None


def _message_ip(message: str) -> str | None:
    for candidate in _IP_CANDIDATE.findall(message):
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            continue
    return None


def _severity_name(code: int) -> str:
    return ("CRITICAL", "CRITICAL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "INFO")[code]


def _none_if_nil(value: str) -> str | None:
    return None if value == "-" else value
