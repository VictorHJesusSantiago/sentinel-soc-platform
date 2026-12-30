"""Bounded STIX 2.1 indicator bundle conversion for threat intelligence imports."""

from __future__ import annotations

import ipaddress
import json
import re
import uuid
from datetime import datetime
from typing import Any

from .validation import ValidationError, bounded_json, clean_text


_BUNDLE_ID = re.compile(r"^bundle--([0-9a-fA-F-]{36})$")
_INDICATOR_ID = re.compile(r"^indicator--([0-9a-fA-F-]{36})$")
_IPV4_PATTERN = re.compile(r"^\[\s*ipv4-addr:value\s*=\s*'([^']{1,64})'\s*\]$")
_IPV6_PATTERN = re.compile(r"^\[\s*ipv6-addr:value\s*=\s*'([^']{1,128})'\s*\]$")
_DOMAIN_PATTERN = re.compile(r"^\[\s*domain-name:value\s*=\s*'([^']{1,253})'\s*\]$")
_HASH_PATTERN = re.compile(
    r"^\[\s*file:hashes\.(?:'SHA-256'|SHA-256)\s*=\s*'([a-fA-F0-9]{64})'\s*\]$"
)


def parse_stix_bundle(bundle: Any, maximum: int = 5_000) -> dict[str, Any]:
    """Convert exact STIX 2.1 IOC patterns into the platform indicator import shape."""
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise ValidationError("STIX import must be a bundle object")
    bounded_json(bundle, max_depth=10, max_items=maximum * 20 + 100)
    try:
        encoded_size = len(json.dumps(bundle, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    except (TypeError, ValueError, UnicodeEncodeError) as error:
        raise ValidationError("STIX bundle contains invalid JSON values") from error
    if encoded_size > 5_000_000:
        raise ValidationError("STIX bundle exceeds the supported size")
    _validate_id(bundle.get("id"), _BUNDLE_ID, "bundle id")
    objects = bundle.get("objects")
    if not isinstance(objects, list) or not 1 <= len(objects) <= maximum:
        raise ValidationError(f"STIX bundle must contain 1 to {maximum} objects")
    indicators = []
    skipped = 0
    seen_ids: set[str] = set()
    for index, item in enumerate(objects):
        if not isinstance(item, dict):
            raise ValidationError(f"STIX object {index + 1} must be an object")
        object_type = item.get("type")
        if object_type != "indicator":
            skipped += 1
            continue
        indicator_id = _validate_id(item.get("id"), _INDICATOR_ID, "indicator id")
        if indicator_id in seen_ids:
            raise ValidationError("STIX bundle contains duplicate indicator ids")
        seen_ids.add(indicator_id)
        revoked = item.get("revoked", False)
        if not isinstance(revoked, bool):
            raise ValidationError("STIX revoked must be a boolean")
        if revoked:
            skipped += 1
            continue
        mapped = _convert_indicator(item, index)
        if mapped is None:
            skipped += 1
            continue
        indicators.append(mapped)
    if not indicators:
        raise ValidationError("STIX bundle contains no supported active indicators")
    return {
        "source": "stix-2.1-import",
        "indicators": indicators,
        "skipped_objects": skipped,
        "bundle_id": bundle["id"],
    }


def _convert_indicator(item: dict[str, Any], index: int) -> dict[str, Any] | None:
    if item.get("spec_version") != "2.1":
        raise ValidationError(f"STIX indicator {index + 1} must use spec_version 2.1")
    created = _validate_timestamp(item.get("created"), "created")
    modified = _validate_timestamp(item.get("modified"), "modified")
    valid_from = _validate_timestamp(item.get("valid_from"), "valid_from")
    if modified is None or valid_from is None:
        raise ValidationError(f"STIX indicator {index + 1} needs modified and valid_from timestamps")
    if created is not None and modified < created:
        raise ValidationError("STIX modified timestamp cannot precede created")
    valid_until = _validate_timestamp(item.get("valid_until"), "valid_until", optional=True)
    if valid_until is not None and valid_until <= valid_from:
        raise ValidationError("STIX valid_until must follow valid_from")
    pattern_type = item.get("pattern_type")
    if pattern_type != "stix":
        return None
    pattern_version = item.get("pattern_version")
    if pattern_version not in (None, "2.1"):
        return None
    pattern = clean_text(item.get("pattern"), "STIX pattern", 512, 1)
    indicator_type, value = _parse_exact_pattern(pattern)
    description_value = item.get("description") or item.get("name") or "Imported STIX indicator"
    description = clean_text(description_value, "STIX description", 500, 1)
    confidence = item.get("confidence", 50)
    if isinstance(confidence, bool) or not isinstance(confidence, int) or not 0 <= confidence <= 100:
        raise ValidationError("STIX confidence must be an integer from 0 to 100")
    return {
        "indicator_type": indicator_type,
        "value": value,
        "confidence": confidence,
        "description": description,
    }


def _parse_exact_pattern(pattern: str) -> tuple[str, str]:
    match = _IPV4_PATTERN.fullmatch(pattern)
    if match:
        return "ipv4", _host_address(match.group(1), 4)
    match = _IPV6_PATTERN.fullmatch(pattern)
    if match:
        return "ipv6", _host_address(match.group(1), 6)
    match = _DOMAIN_PATTERN.fullmatch(pattern)
    if match:
        return "domain", match.group(1).rstrip(".").lower()
    match = _HASH_PATTERN.fullmatch(pattern)
    if match:
        return "sha256", match.group(1).lower()
    raise ValidationError("STIX indicator pattern must be one exact IP, domain or SHA-256 match")


def _host_address(value: str, version: int) -> str:
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as error:
        raise ValidationError("STIX IP pattern contains an invalid address") from error
    if network.version != version or network.prefixlen != network.max_prefixlen:
        raise ValidationError("STIX IP pattern must identify one exact host address")
    return str(network.network_address)


def _validate_id(value: Any, pattern: re.Pattern[str], field: str) -> str:
    text = clean_text(value, field, 64, 1)
    match = pattern.fullmatch(text)
    if not match:
        raise ValidationError(f"STIX {field} has an invalid type prefix or UUID")
    try:
        uuid.UUID(match.group(1))
    except ValueError as error:
        raise ValidationError(f"STIX {field} has an invalid UUID") from error
    return text


def _validate_timestamp(value: Any, field: str, optional: bool = False) -> datetime | None:
    if value is None and optional:
        return None
    text = clean_text(value, f"STIX {field}", 64, 1)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValidationError(f"STIX {field} must be a timestamp") from error
    if parsed.tzinfo is None:
        raise ValidationError(f"STIX {field} must include a timezone")
    return parsed
