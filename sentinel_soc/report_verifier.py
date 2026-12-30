"""Offline validation for sanitized incident report exports."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .reporting import (
    MAX_ALERT_EVENTS, MAX_ATTACHMENTS, MAX_COMMENTS, MAX_PLAYBOOK_RUNS,
    MAX_REPORT_BYTES, MAX_TIMELINE, REPORT_VERSION,
)


DIGEST_PATTERN = re.compile(r"^[0-9a-f]{64}$")
EXPECTED_COVERAGE = "all report fields except report_integrity"
EXPECTED_MEANING = "content checksum, not a digital signature"
MAX_INPUT_BYTES = MAX_REPORT_BYTES * 2
MAX_NESTING_DEPTH = 12
MAX_JSON_NODES = 50_000
MAX_JSON_STRING = 16_384
MAX_JSON_OBJECT_KEYS = 200
MAX_JSON_ARRAY_ITEMS = 1_000


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """Stable result shape suitable for a CLI or integration consumer."""

    valid: bool
    reason: str | None
    digest: str | None
    byte_count: int
    report_version: int | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class DuplicateJSONKeyError(ValueError):
    """Raised when an imported JSON object has ambiguous duplicate keys."""


def verify_case_report(report: Any) -> VerificationResult:
    """Check report shape, bounds, completeness metadata, and the content hash."""
    if not isinstance(report, dict):
        return _invalid("report.root_not_object")
    version = report.get("report_version")
    if type(version) is not int or version != REPORT_VERSION:
        return _invalid("report.unsupported_version", version=_version_value(version))
    structural_error = _validate_report_structure(report)
    if structural_error:
        return _invalid(structural_error, version=version)
    integrity = report.get("report_integrity")
    if not isinstance(integrity, dict):
        return _invalid("report.integrity_missing", version=version)
    if integrity.get("algorithm") != "SHA-256":
        return _invalid("report.algorithm_unsupported", version=version)
    if integrity.get("covered_fields") != EXPECTED_COVERAGE:
        return _invalid("report.coverage_unsupported", version=version)
    if integrity.get("meaning") != EXPECTED_MEANING:
        return _invalid("report.integrity_metadata_invalid", version=version)
    expected_digest = integrity.get("digest")
    if not isinstance(expected_digest, str) or not DIGEST_PATTERN.fullmatch(expected_digest):
        return _invalid("report.digest_malformed", version=version)
    payload = {key: value for key, value in report.items() if key != "report_integrity"}
    try:
        encoded = _canonical_json(payload)
    except (TypeError, ValueError, UnicodeError, RecursionError):
        return _invalid("report.json_value_invalid", version=version)
    byte_count = len(encoded)
    if byte_count > MAX_REPORT_BYTES:
        return _invalid("report.size_exceeded", version=version, byte_count=byte_count)
    actual_digest = hashlib.sha256(encoded).hexdigest()
    if not hmac.compare_digest(actual_digest, expected_digest):
        return VerificationResult(False, "report.digest_mismatch", actual_digest,
                                  byte_count, version)
    return VerificationResult(True, None, actual_digest, byte_count, version)


def parse_case_report(data: bytes) -> VerificationResult:
    """Parse strict UTF-8 JSON while rejecting ambiguous or nonstandard values."""
    if not isinstance(data, bytes):
        return _invalid("report.input_not_bytes")
    if len(data) > MAX_INPUT_BYTES:
        return _invalid("report.input_size_exceeded", byte_count=len(data))
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return _invalid("report.utf8_invalid", byte_count=len(data))
    try:
        report = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_nonstandard_constant,
        )
    except DuplicateJSONKeyError:
        return _invalid("report.duplicate_json_key", byte_count=len(data))
    except (json.JSONDecodeError, ValueError, RecursionError):
        return _invalid("report.json_invalid", byte_count=len(data))
    result = verify_case_report(report)
    if result.byte_count == 0:
        return VerificationResult(result.valid, result.reason, result.digest,
                                  len(data), result.report_version)
    return result


def verify_case_report_file(path: str | Path) -> VerificationResult:
    """Read one bounded local JSON report without following it with extra parsing."""
    try:
        report_path = Path(path)
        with report_path.open("rb") as stream:
            data = stream.read(MAX_INPUT_BYTES + 1)
        if len(data) > MAX_INPUT_BYTES:
            return _invalid("report.input_size_exceeded", byte_count=len(data))
    except (OSError, TypeError, ValueError):
        return _invalid("report.file_unreadable")
    return parse_case_report(data)


def _validate_report_structure(report: dict[str, Any]) -> str | None:
    mandatory = {
        "generated_at", "tenant_id", "case", "alert", "timeline", "comments",
        "attachments", "playbook_runs", "collection_status", "report_integrity",
    }
    if not mandatory.issubset(report):
        return "report.required_field_missing"
    if not isinstance(report["generated_at"], str) or not 1 <= len(report["generated_at"]) <= 64:
        return "report.generated_at_invalid"
    if not isinstance(report["tenant_id"], str) or not 1 <= len(report["tenant_id"]) <= 160:
        return "report.tenant_invalid"
    if not isinstance(report["case"], dict) or not isinstance(report["case"].get("id"), str):
        return "report.case_invalid"
    if report["alert"] is not None and not isinstance(report["alert"], dict):
        return "report.alert_invalid"
    collections = {
        "timeline": (MAX_TIMELINE, len(report["timeline"]) if isinstance(report["timeline"], list) else -1),
        "comments": (MAX_COMMENTS, len(report["comments"]) if isinstance(report["comments"], list) else -1),
        "attachments": (MAX_ATTACHMENTS, len(report["attachments"]) if isinstance(report["attachments"], list) else -1),
        "playbook_runs": (MAX_PLAYBOOK_RUNS, len(report["playbook_runs"]) if isinstance(report["playbook_runs"], list) else -1),
        "alert_events": (MAX_ALERT_EVENTS, _alert_event_count(report["alert"])),
    }
    if not isinstance(report["collection_status"], dict):
        return "report.collection_status_invalid"
    for collection, (maximum, included_size) in collections.items():
        if included_size < 0 or included_size > maximum:
            return f"report.collection_invalid.{collection}"
        status_error = _validate_collection_status(
            report["collection_status"].get(collection), included_size,
        )
        if status_error:
            return f"{status_error}.{collection}"
    return _validate_json_budget(report)


def _validate_collection_status(status: Any, included_size: int) -> str | None:
    if not isinstance(status, dict):
        return "report.collection_status_missing"
    total = status.get("total")
    included = status.get("included")
    truncated = status.get("truncated")
    if type(total) is not int or type(included) is not int or type(truncated) is not bool:
        return "report.collection_status_invalid"
    if total < 0 or included != included_size or total < included:
        return "report.collection_counts_inconsistent"
    if truncated != (total > included):
        return "report.collection_truncation_inconsistent"
    return None


def _validate_json_budget(report: dict[str, Any]) -> str | None:
    pending: list[tuple[Any, int]] = [(report, 0)]
    visited = 0
    while pending:
        value, depth = pending.pop()
        visited += 1
        if visited > MAX_JSON_NODES:
            return "report.node_limit_exceeded"
        if depth > MAX_NESTING_DEPTH:
            return "report.depth_limit_exceeded"
        if isinstance(value, dict):
            if len(value) > MAX_JSON_OBJECT_KEYS:
                return "report.object_limit_exceeded"
            for key, child in value.items():
                if not isinstance(key, str) or len(key) > 128:
                    return "report.object_key_invalid"
                pending.append((child, depth + 1))
        elif isinstance(value, list):
            if len(value) > MAX_JSON_ARRAY_ITEMS:
                return "report.array_limit_exceeded"
            pending.extend((child, depth + 1) for child in value)
        elif isinstance(value, str):
            if len(value) > MAX_JSON_STRING:
                return "report.string_limit_exceeded"
        elif isinstance(value, float):
            if not math.isfinite(value):
                return "report.non_finite_number"
        elif value is None or isinstance(value, (bool, int)):
            if isinstance(value, int) and not isinstance(value, bool) and abs(value) > 2**63 - 1:
                return "report.integer_limit_exceeded"
        else:
            return "report.value_type_unsupported"
    return None


def _alert_event_count(alert: Any) -> int:
    if alert is None:
        return 0
    if not isinstance(alert, dict) or not isinstance(alert.get("events"), list):
        return -1
    return len(alert["events"])


def _canonical_json(value: Any) -> bytes:
    text = json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False)
    return text.encode("utf-8", errors="strict")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateJSONKeyError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_nonstandard_constant(value: str) -> None:
    raise ValueError(f"nonstandard JSON constant is not accepted: {value}")


def _version_value(value: Any) -> int | None:
    return value if type(value) is int else None


def _invalid(reason: str, version: int | None = None,
             byte_count: int = 0) -> VerificationResult:
    return VerificationResult(False, reason, None, byte_count, version)
