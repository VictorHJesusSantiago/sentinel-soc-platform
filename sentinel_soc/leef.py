"""Bounded IBM Log Event Extended Format parsing for defensive feeds."""

from __future__ import annotations

import re
from typing import Any

from .util import now_utc
from .validation import ValidationError, event_time


MAX_LEEF_BYTES = 16_384
MAX_ATTRIBUTES = 128
MAX_ATTRIBUTE_VALUE = 4_096
_KEY = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_HEX_DELIMITER = re.compile(r"^(?:0x|x)([A-Fa-f0-9]{1,4})$")
_ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}T")


def parse_leef(line: str, source_id: str = "source-synthetic") -> dict[str, Any]:
    """Normalize one LEEF 1.0 or 2.0 message into the shared event shape."""
    if not isinstance(line, str):
        raise ValidationError("LEEF record must be text")
    try:
        byte_length = len(line.encode("utf-8", errors="strict"))
    except UnicodeEncodeError as error:
        raise ValidationError("LEEF record must contain valid Unicode") from error
    if not line or byte_length > MAX_LEEF_BYTES:
        raise ValidationError("LEEF record exceeds the supported size")
    if "\x00" in line or "\r" in line or "\n" in line:
        raise ValidationError("LEEF record must contain exactly one safe message")
    header, payload, delimiter = _header_and_payload(line)
    version, vendor, product, product_version, event_id = header
    if any(not value or len(value) > 255 for value in header[1:]):
        raise ValidationError("LEEF header contains an empty or oversized field")
    attributes = _parse_attributes(payload, delimiter)
    occurred_at, timestamp_missing = _event_timestamp(attributes)
    event_type, outcome = _classify(header, attributes)
    severity_value = _severity(attributes.get("sev", "INFO"))
    if outcome == "failure" and severity_value in {"INFO", "LOW"}:
        severity_value = "MEDIUM"
    actor = _first(attributes, "usrName", "username", "user", "account")
    source_ip = _first(attributes, "src", "source", "source_ip")
    destination_ip = _first(attributes, "dst", "destination", "destination_ip")
    country = _first(attributes, "srcCountry", "country", "sourceCountry")
    return {
        "source_id": source_id,
        "occurred_at": occurred_at,
        "event_type": event_type,
        "severity": severity_value,
        "actor": actor,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "outcome": outcome,
        "country": country,
        "attributes": {
            "leef_version": version,
            "device_vendor": vendor,
            "device_product": product,
            "device_version": product_version,
            "event_id": event_id,
            "timestamp_missing": timestamp_missing,
            "extension": attributes,
        },
    }


def _header_and_payload(line: str) -> tuple[tuple[str, str, str, str, str], str, str]:
    if line.startswith("LEEF:1.0|"):
        fields = line.split("|", 5)
        if len(fields) != 6:
            raise ValidationError("LEEF 1.0 header must contain five pipe separators")
        version_token, vendor, product, product_version, event_id, payload = fields
        delimiter = "\t"
    elif line.startswith("LEEF:2.0|"):
        fields = line.split("|", 6)
        if len(fields) != 7:
            raise ValidationError("LEEF 2.0 header must include a delimiter character")
        version_token, vendor, product, product_version, event_id, delimiter_token, payload = fields
        delimiter = _decode_delimiter(delimiter_token)
    else:
        raise ValidationError("LEEF version must be 1.0 or 2.0")
    if not payload:
        raise ValidationError("LEEF payload must contain event attributes")
    return (version_token[5:], vendor, product, product_version, event_id), payload, delimiter


def _decode_delimiter(value: str) -> str:
    if len(value) == 1:
        if value == "\t":
            return value
        if 33 <= ord(value) <= 126 and value not in {"|", "=", "\\", '"'}:
            return value
        raise ValidationError("LEEF delimiter must be a safe printable character or tab")
    match = _HEX_DELIMITER.fullmatch(value)
    if not match:
        raise ValidationError("LEEF 2.0 delimiter must be one character or a hex byte")
    numeric = int(match.group(1), 16)
    if numeric > 255:
        raise ValidationError("LEEF delimiter hex value is outside the byte range")
    decoded = chr(numeric)
    if decoded == "\t":
        return decoded
    if not 33 <= numeric <= 126 or decoded in {"|", "=", "\\", '"'}:
        raise ValidationError("LEEF delimiter cannot be a framing or control character")
    return decoded


def _parse_attributes(payload: str, delimiter: str) -> dict[str, str]:
    parts = _split_payload(payload, delimiter)
    if len(parts) > MAX_ATTRIBUTES:
        raise ValidationError("LEEF payload contains too many attributes")
    result: dict[str, str] = {}
    for index, part in enumerate(parts):
        if not part and index == len(parts) - 1:
            continue
        if not part or "=" not in part:
            raise ValidationError(f"LEEF attribute {index + 1} must use key=value syntax")
        key, value = part.split("=", 1)
        key = key.strip()
        value = _unescape(value.strip())
        if not _KEY.fullmatch(key):
            raise ValidationError(f"LEEF attribute {index + 1} has an invalid key")
        if len(value) > MAX_ATTRIBUTE_VALUE:
            raise ValidationError(f"LEEF value for {key} exceeds the supported size")
        if key in result:
            raise ValidationError(f"LEEF payload repeats the {key} key")
        result[key] = value
    if not result:
        raise ValidationError("LEEF payload contains no attributes")
    return result


def _split_payload(payload: str, delimiter: str) -> list[str]:
    """Split a LEEF payload without treating escaped delimiters as boundaries."""
    parts: list[str] = []
    current: list[str] = []
    cursor = 0
    while cursor < len(payload):
        character = payload[cursor]
        if character == "\\" and cursor + 1 < len(payload):
            following = payload[cursor + 1]
            if following == delimiter:
                current.append(delimiter)
                cursor += 2
                continue
            current.extend((character, following))
            cursor += 2
            continue
        if character == delimiter:
            parts.append("".join(current))
            current.clear()
        else:
            current.append(character)
        cursor += 1
    parts.append("".join(current))
    return parts


def _unescape(value: str) -> str:
    output: list[str] = []
    cursor = 0
    while cursor < len(value):
        if value[cursor] == "\\" and cursor + 1 < len(value):
            following = value[cursor + 1]
            if following in {"\\", "t", "n", "r", "="}:
                output.append({"t": " ", "n": " ", "r": " "}.get(following, following))
                cursor += 2
                continue
        output.append(value[cursor])
        cursor += 1
    return "".join(output)


def _event_timestamp(attributes: dict[str, str]) -> tuple[str, bool]:
    for key in ("devTime", "eventTime", "timestamp", "time"):
        value = attributes.get(key)
        if value:
            if not _ISO_DATE.match(value):
                raise ValidationError(f"LEEF {key} must be a valid ISO-8601 timestamp")
            try:
                return event_time(value), False
            except ValidationError as error:
                raise ValidationError(f"LEEF {key} must be a valid ISO-8601 timestamp") from error
    return now_utc(), True


def _classify(header: tuple[str, str, str, str, str],
              attributes: dict[str, str]) -> tuple[str, str]:
    searchable = " ".join([header[4], *[attributes.get(key, "")
                                        for key in ("cat", "msg", "action", "eventName")]]).lower()
    if any(term in searchable for term in ("failed login", "login failure", "authentication failure", "invalid password")):
        return "auth_failure", "failure"
    if any(term in searchable for term in ("successful login", "login success", "authentication success")):
        return "auth_success", "success"
    if any(term in searchable for term in ("malware", "ransomware", "virus detected")):
        return "malware_detected", "unknown"
    if any(term in searchable for term in ("privilege", "role granted", "administrator added")):
        return "privilege_change", "unknown"
    if any(term in searchable for term in ("blocked", "denied", "firewall drop", "policy violation")):
        return "network_blocked", "blocked"
    if any(term in searchable for term in ("allowed", "accepted", "firewall accept")):
        return "network_allowed", "allowed"
    result = _first(attributes, "outcome", "status", "result")
    lowered = (result or "").lower()
    if "fail" in lowered or "deny" in lowered:
        return "security_event", "failure"
    if "success" in lowered or "allow" in lowered:
        return "security_event", "success"
    return "security_event", "unknown"


def _severity(value: str) -> str:
    normalized = value.strip().upper()
    if normalized.isdigit() and 0 <= int(normalized) <= 10:
        number = int(normalized)
        if number >= 9:
            return "CRITICAL"
        if number >= 7:
            return "HIGH"
        if number >= 4:
            return "MEDIUM"
        if number >= 1:
            return "LOW"
        return "INFO"
    if normalized in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        return normalized
    raise ValidationError("LEEF severity must be 0 through 10 or a known severity label")


def _first(attributes: dict[str, str], *keys: str) -> str | None:
    lowered = {key.lower(): value for key, value in attributes.items()}
    for key in keys:
        value = lowered.get(key.lower())
        if value and value != "-":
            return value[:256]
    return None
