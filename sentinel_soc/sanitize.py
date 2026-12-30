"""Redaction and safe evidence rendering for untrusted security telemetry."""

from __future__ import annotations

import json
import csv
import io
import re
from typing import Any


SENSITIVE_KEYS = {
    "password", "passwd", "secret", "client_secret", "token", "access_token",
    "refresh_token", "authorization", "cookie", "set-cookie", "api_key", "apikey",
    "private_key", "credential", "credentials", "ssn", "social_security_number",
}
EMAIL = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{12,}")
HTTP_BASIC = re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/]{16,}={0,2}")
PASSWORD_PAIR = re.compile(
    r"(?i)\b(password|passwd|token|api[_-]?key|authorization|cookie|secret|"
    r"client[_-]?secret|access[_-]?token|refresh[_-]?token|credential)=([^\s&,;]+)"
)
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def redact_text(value: str, maximum: int = 16_384) -> str:
    clipped = value[:maximum]
    clipped = BEARER.sub("Bearer [REDACTED]", clipped)
    clipped = HTTP_BASIC.sub("Basic [REDACTED]", clipped)
    clipped = PASSWORD_PAIR.sub(lambda match: f"{match.group(1)}=[REDACTED]", clipped)
    clipped = EMAIL.sub("[REDACTED_EMAIL]", clipped)
    return CONTROL.sub("", clipped)


def redact_object(value: Any, depth: int = 0, maximum_list_items: int = 500) -> Any:
    if depth > 10:
        return "[TRUNCATED_DEPTH]"
    if not isinstance(maximum_list_items, int) or maximum_list_items < 0 or maximum_list_items > 10_000:
        raise ValueError("maximum list size must be between zero and 10000")
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, child in list(value.items())[:200]:
            safe_key = redact_text(str(key), 128)
            if safe_key.lower().replace("-", "_") in SENSITIVE_KEYS:
                result[safe_key] = "[REDACTED]"
            else:
                result[safe_key] = redact_object(child, depth + 1, maximum_list_items)
        return result
    if isinstance(value, list):
        return [redact_object(child, depth + 1, maximum_list_items)
                for child in value[:maximum_list_items]]
    if isinstance(value, str):
        return redact_text(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return "[UNSUPPORTED_VALUE]"


def safe_json(value: Any) -> str:
    return json.dumps(redact_object(value), ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def safe_filename(value: str) -> str:
    normalized = value.replace("\\", "/").split("/")[-1]
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", normalized)[:100].strip("._")
    return cleaned or "evidence.txt"


def safe_display(value: Any, maximum: int = 1000) -> str:
    if not isinstance(value, str):
        value = str(value)
    return redact_text(value, maximum).strip()


def redact_csv(text: str, maximum_rows: int = 5000, maximum_columns: int = 100) -> str:
    """Redact secret columns and neutralize spreadsheet formula cells in evidence."""
    if len(text.encode("utf-8")) > 1_000_000:
        raise ValueError("CSV evidence exceeds 1 MB")
    try:
        reader = csv.reader(io.StringIO(text, newline=""), strict=True)
        rows = []
        for row_index, row in enumerate(reader):
            if row_index >= maximum_rows:
                raise ValueError("CSV evidence contains too many rows")
            if len(row) > maximum_columns:
                raise ValueError("CSV evidence contains too many columns")
            rows.append(row)
    except csv.Error as error:
        raise ValueError("CSV evidence is malformed") from error
    if not rows:
        return ""
    headers = [redact_text(value, 128).strip().lower().replace("-", "_") for value in rows[0]]
    sensitive_columns = {
        index for index, header in enumerate(headers)
        if header in SENSITIVE_KEYS or any(term in header for term in ("password", "secret", "token", "credential"))
    }
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow([redact_text(value, 128) for value in rows[0]])
    for row in rows[1:]:
        safe_cells = []
        for index, value in enumerate(row):
            safe_value = "[REDACTED]" if index in sensitive_columns else redact_text(value, 16_384)
            stripped = safe_value.lstrip(" \t\r\n")
            formula_like = stripped.startswith(("=", "+", "@"))
            formula_like = formula_like or (stripped.startswith("-") and not re.fullmatch(r"-\d+(?:\.\d+)?", stripped))
            if formula_like:
                safe_value = "'" + safe_value
            safe_cells.append(safe_value)
        writer.writerow(safe_cells)
    return output.getvalue()


def redact_mapping_text(value: Any, field: str, maximum: int = 1000) -> str:
    """Validate human-readable feed metadata and remove embedded identifiers."""
    if not isinstance(value, str):
        raise ValueError(f"{field} must be text")
    cleaned = value.strip()
    if len(cleaned) > maximum:
        raise ValueError(f"{field} exceeds {maximum} characters")
    if any(ord(character) < 32 and character not in "\r\n\t" for character in cleaned):
        raise ValueError(f"{field} contains a control character")
    return redact_text(cleaned, maximum)


def redact_line_collection(lines: list[str], maximum_lines: int = 1000) -> list[str]:
    """Sanitize bounded diagnostic text before placing it into response evidence."""
    if len(lines) > maximum_lines:
        raise ValueError("text collection exceeds the supported number of lines")
    cleaned = []
    for line in lines:
        if not isinstance(line, str):
            raise ValueError("each diagnostic line must be text")
        cleaned.append(redact_text(line, 4000))
    return cleaned
