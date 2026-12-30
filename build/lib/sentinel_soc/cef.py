"""Bounded Common Event Format parsing for defensive security telemetry."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from .validation import ValidationError, event_time


MAX_CEF_BYTES = 16_384
HEADER_FIELD_COUNT = 8
MAX_EXTENSION_FIELDS = 96
MAX_EXTENSION_VALUE = 4_096
_KEY = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_EPOCH = re.compile(r"^\d{10,13}$")
_START_KEY = re.compile(r"(?<!\\)(?:^|\s)([A-Za-z][A-Za-z0-9_.-]{0,63})=")
_SENSITIVE_LABEL = re.compile(r"(?:pass(?:word)?|secret|token|credential|api[ _-]?key|auth)", re.I)


def parse_cef(line: str, source_id: str) -> dict[str, Any]:
    """Convert one CEF record into the platform's normalized input shape."""
    if not isinstance(line, str):
        raise ValidationError("CEF record must be text")
    try:
        encoded = line.encode("utf-8", errors="strict")
    except UnicodeEncodeError as error:
        raise ValidationError("CEF record must contain valid Unicode text") from error
    if len(encoded) > MAX_CEF_BYTES:
        raise ValidationError("CEF record exceeds the supported size")
    if "\x00" in line or "\r" in line or "\n" in line:
        raise ValidationError("CEF record must contain exactly one safe text line")
    fields = _split_header(line.strip())
    if len(fields) != HEADER_FIELD_COUNT:
        raise ValidationError("CEF record must contain seven header separators")
    version = fields[0]
    if not re.fullmatch(r"CEF:\d{1,2}", version):
        raise ValidationError("CEF version marker is invalid")
    vendor, product, device_version, signature, name, cef_severity = fields[1:7]
    header_values = (vendor, product, device_version, signature, name, cef_severity)
    if any(not item or len(item) > 256 for item in header_values):
        raise ValidationError("CEF header contains an empty or oversized field")
    if not vendor.isprintable() or not product.isprintable() or not name.isprintable():
        raise ValidationError("CEF header contains a non-printable field")
    extension = _parse_extension(fields[7])
    extension = _redact_labeled_custom_fields(extension)
    numeric_severity = _severity_number(cef_severity)
    event_type, outcome = _classify_event(signature, name, extension)
    occurred_at = _extension_time(extension)
    actor = _first_value(extension, "suser", "sntdom", "duser", "dntdom", "duid")
    source_ip = _first_value(extension, "src", "sourceAddress", "source_ip")
    destination_ip = _first_value(extension, "dst", "destinationAddress", "destination_ip")
    country = _first_value(extension, "sourceCountry", "country", "cs1")
    attributes = {
        "cef_version": version[4:],
        "device_vendor": _unescape(vendor),
        "device_product": _unescape(product),
        "device_version": _unescape(device_version),
        "signature_id": _unescape(signature),
        "signature_name": _unescape(name),
        "device_severity": numeric_severity,
        "extension": extension,
    }
    if "dvc" in extension:
        attributes["device_address"] = extension["dvc"]
    return {
        "source_id": source_id,
        "occurred_at": occurred_at,
        "event_type": event_type,
        "severity": _severity_label(numeric_severity),
        "actor": actor,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "outcome": outcome,
        "country": country,
        "attributes": attributes,
    }


def _split_header(line: str) -> list[str]:
    """Split the eight header sections while honoring escaped delimiters."""
    sections: list[str] = []
    current: list[str] = []
    escaped = False
    for character in line:
        if escaped:
            current.extend(("\\", character))
            escaped = False
            continue
        if character == "\\":
            escaped = True
            continue
        if character == "|" and len(sections) < HEADER_FIELD_COUNT - 1:
            sections.append("".join(current))
            current.clear()
            continue
        current.append(character)
        if len(current) > MAX_CEF_BYTES:
            raise ValidationError("CEF header field exceeds the supported size")
    if escaped:
        current.append("\\")
    sections.append("".join(current))
    return sections


def _parse_extension(extension_text: str) -> dict[str, str]:
    if not extension_text:
        return {}
    if len(extension_text) > MAX_CEF_BYTES:
        raise ValidationError("CEF extension exceeds the supported size")
    matches = list(_START_KEY.finditer(extension_text))
    if not matches:
        raise ValidationError("CEF extension contains no key-value fields")
    if len(matches) > MAX_EXTENSION_FIELDS:
        raise ValidationError("CEF extension contains too many fields")
    result: dict[str, str] = {}
    if extension_text[:matches[0].start()].strip():
        raise ValidationError("CEF extension begins with malformed text")
    for index, match in enumerate(matches):
        key = match.group(1)
        if not _KEY.fullmatch(key):
            raise ValidationError("CEF extension contains an invalid key")
        start = match.end()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(extension_text)
        value = extension_text[start:end].strip()
        if len(value) > MAX_EXTENSION_VALUE:
            raise ValidationError(f"CEF extension value for {key} is too long")
        if key in result:
            raise ValidationError(f"CEF extension repeats the {key} field")
        result[key] = _unescape(value)
    return result


def _unescape(value: str) -> str:
    """Decode CEF escapes without interpreting arbitrary backslash sequences."""
    output: list[str] = []
    cursor = 0
    translations = {"\\\\": "\\", "\\|": "|", "\\=": "=", "\\n": " ", "\\r": " "}
    while cursor < len(value):
        if value[cursor] == "\\" and cursor + 1 < len(value):
            pair = value[cursor:cursor + 2]
            output.append(translations.get(pair, value[cursor + 1]))
            cursor += 2
        else:
            output.append(value[cursor])
            cursor += 1
    return "".join(output)


def _severity_number(value: str) -> int:
    candidate = value.strip()
    if not re.fullmatch(r"(?:[0-9]|10)", candidate):
        named = {"UNKNOWN": 0, "LOW": 3, "MEDIUM": 5, "HIGH": 8, "VERY-HIGH": 10}
        if candidate.upper() not in named:
            raise ValidationError("CEF severity must be 0 through 10 or a known label")
        return named[candidate.upper()]
    return int(candidate)


def _severity_label(value: int) -> str:
    if value >= 9:
        return "CRITICAL"
    if value >= 7:
        return "HIGH"
    if value >= 4:
        return "MEDIUM"
    if value >= 1:
        return "LOW"
    return "INFO"


def _classify_event(signature: str, name: str,
                    extension: dict[str, str]) -> tuple[str, str]:
    searchable = " ".join((signature, name, extension.get("cat", ""))).lower()
    result = _first_value(extension, "outcome", "result", "status", "act")
    outcome = _normalize_outcome(result)
    if any(term in searchable for term in ("failed login", "authentication failure", "invalid password")):
        return "auth_failure", "failure"
    if any(term in searchable for term in ("successful login", "authentication success", "login accepted")):
        return "auth_success", "success"
    if any(term in searchable for term in ("malware", "ransomware", "virus detected")):
        return "malware_detected", outcome
    if any(term in searchable for term in ("privilege", "role change", "administrator granted")):
        return "privilege_change", outcome
    if any(term in searchable for term in ("blocked", "denied", "firewall drop", "policy violation")):
        return "network_blocked", "blocked"
    if any(term in searchable for term in ("allowed", "firewall accept", "policy permit")):
        return "network_allowed", "allowed"
    return "security_alert", outcome


def _normalize_outcome(value: str | None) -> str:
    if value is None:
        return "unknown"
    lowered = value.strip().lower()
    if any(word in lowered for word in ("fail", "denied", "reject", "blocked", "drop")):
        return "failure" if "fail" in lowered else "blocked"
    if any(word in lowered for word in ("success", "allow", "accept", "permit", "passed")):
        return "success" if "success" in lowered else "allowed"
    return "unknown"


def _first_value(extension: dict[str, str], *keys: str) -> str | None:
    for key in keys:
        value = extension.get(key)
        if value:
            return value[:256]
    return None


def _redact_labeled_custom_fields(extension: dict[str, str]) -> dict[str, str]:
    """Redact CEF custom strings whose companion labels identify credentials."""
    safe = dict(extension)
    for index in range(1, 7):
        value_key = f"cs{index}"
        label_key = f"cs{index}Label"
        label_value = safe.get(label_key, "")
        if value_key in safe and _SENSITIVE_LABEL.search(label_value):
            safe[value_key] = "[REDACTED]"
    return safe


def _extension_time(extension: dict[str, str]) -> str:
    for key in ("rt", "end", "deviceReceiptTime", "start", "dvchostTime"):
        candidate = extension.get(key)
        if not candidate:
            continue
        try:
            if _EPOCH.fullmatch(candidate):
                amount = int(candidate)
                if len(candidate) == 13:
                    amount //= 1000
                parsed = datetime.fromtimestamp(amount, timezone.utc)
                return event_time(parsed.isoformat())
            return event_time(candidate)
        except (ValueError, OverflowError, OSError, ValidationError):
            continue
    raise ValidationError("CEF extension must contain a valid event time")
