"""Input validation shared by ingestion and case management workflows."""

from __future__ import annotations

import ipaddress
import json
import math
import re
from datetime import datetime, timezone
from typing import Any


class ValidationError(ValueError):
    """A safe, client-displayable validation failure."""


_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
_USERNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")
_LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._:/@-]{0,159}$")
_HASH = re.compile(r"^[a-fA-F0-9]{64}$")
_DANGEROUS = ("\x00", "\u202e", "\u202d", "\u2066", "\u2067", "\u2068", "\u2069")


def require_object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValidationError(f"{label} must be a JSON object")
    if len(value) > 100:
        raise ValidationError(f"{label} has too many fields")
    return value


def clean_text(value: Any, label: str, maximum: int, minimum: int = 0) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be text")
    result = value.strip()
    if len(result) < minimum or len(result) > maximum:
        raise ValidationError(f"{label} must contain {minimum} to {maximum} characters")
    if any(ord(char) < 32 and char not in "\t\n\r" for char in result):
        raise ValidationError(f"{label} contains a control character")
    if any(marker in result for marker in _DANGEROUS):
        raise ValidationError(f"{label} contains a prohibited control marker")
    return result


def identifier(value: Any, label: str = "identifier") -> str:
    result = clean_text(value, label, 128, 1)
    if not _IDENTIFIER.fullmatch(result):
        raise ValidationError(f"{label} contains unsupported characters")
    return result


def username(value: Any) -> str:
    result = clean_text(value, "username", 64, 2)
    if not _USERNAME.fullmatch(result):
        raise ValidationError("username format is invalid")
    return result


def label(value: Any, field: str = "label") -> str:
    result = clean_text(value, field, 160, 1)
    if not _LABEL.fullmatch(result):
        raise ValidationError(f"{field} contains unsupported characters")
    return result


def severity(value: Any) -> str:
    normalized = clean_text(value, "severity", 16, 1).upper()
    if normalized not in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        raise ValidationError("severity must be INFO, LOW, MEDIUM, HIGH or CRITICAL")
    return normalized


def event_time(value: Any) -> str:
    if not isinstance(value, str) or len(value) > 64:
        raise ValidationError("occurred_at must be an ISO-8601 timestamp")
    candidate = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as error:
        raise ValidationError("occurred_at must be an ISO-8601 timestamp") from error
    if parsed.tzinfo is None:
        raise ValidationError("occurred_at must include a timezone")
    normalized = parsed.astimezone(timezone.utc)
    now = datetime.now(timezone.utc)
    if normalized.year < 2000 or normalized > now.replace(year=now.year + 1):
        raise ValidationError("occurred_at is outside the supported range")
    return normalized.isoformat(timespec="seconds")


def ip_address(value: Any, field: str) -> str | None:
    if value is None or value == "":
        return None
    candidate = clean_text(value, field, 64, 1)
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError as error:
        raise ValidationError(f"{field} must be an IP address") from error


def digest(value: Any, field: str = "sha256") -> str:
    result = clean_text(value, field, 64, 64)
    if not _HASH.fullmatch(result):
        raise ValidationError(f"{field} must be a 64 character hexadecimal digest")
    return result.lower()


def bounded_json(value: Any, max_depth: int = 10, max_items: int = 2000) -> Any:
    """Reject deeply nested or excessively wide attacker controlled objects."""
    pending = [(value, 0)]
    visited = 0
    while pending:
        current, depth = pending.pop()
        visited += 1
        if visited > max_items:
            raise ValidationError("JSON document contains too many values")
        if depth > max_depth:
            raise ValidationError("JSON document is nested too deeply")
        if isinstance(current, dict):
            pending.extend((child, depth + 1) for child in current.values())
            if any(not isinstance(key, str) or len(key) > 128 for key in current):
                raise ValidationError("JSON object has an invalid field name")
        elif isinstance(current, list):
            pending.extend((child, depth + 1) for child in current)
        elif isinstance(current, float) and not math.isfinite(current):
            raise ValidationError("JSON document contains a non-finite number")
        elif isinstance(current, str) and len(current) > 16_384:
            raise ValidationError("JSON string value is too long")
        elif not isinstance(current, (str, int, float, bool, type(None))):
            raise ValidationError("JSON document contains an unsupported value")
    return value


def parse_json_bytes(payload: bytes, maximum: int) -> Any:
    if len(payload) > maximum:
        raise ValidationError("request body exceeds the configured size limit")
    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise ValidationError("request body must be valid UTF-8") from error
    try:
        parsed = json.loads(text, parse_constant=_reject_constant)
    except (json.JSONDecodeError, ValueError) as error:
        raise ValidationError("request body must contain valid JSON") from error
    return bounded_json(parsed)


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant {value}")
