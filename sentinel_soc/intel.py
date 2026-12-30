"""Tenant-scoped threat indicator import and event enrichment."""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import sqlite3
from typing import Any

from .sanitize import redact_text
from .stix import parse_stix_bundle
from .util import new_id, now_utc
from .validation import ValidationError, clean_text, digest, ip_address


ALLOWED_TYPES = {"ipv4", "ipv6", "sha256", "domain"}


def normalize_indicator(kind: Any, value: Any) -> tuple[str, str]:
    if not isinstance(kind, str) or kind.lower() not in ALLOWED_TYPES:
        raise ValidationError("indicator_type must be ipv4, ipv6, sha256 or domain")
    indicator_type = kind.lower()
    text = clean_text(value, "indicator value", 253, 1)
    if indicator_type in {"ipv4", "ipv6"}:
        parsed = ipaddress.ip_address(text)
        if parsed.version != int(indicator_type[-1]):
            raise ValidationError("indicator IP version does not match indicator_type")
        return indicator_type, str(parsed)
    if indicator_type == "sha256":
        return indicator_type, digest(text)
    domain = text.rstrip(".").lower()
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", domain):
        raise ValidationError("domain indicator must be an ASCII DNS name")
    return indicator_type, domain


def import_json(connection: sqlite3.Connection, tenant_id: str, payload: Any,
                maximum: int = 5000) -> dict[str, int]:
    if not isinstance(payload, dict) or not isinstance(payload.get("indicators"), list):
        raise ValidationError("threat feed must contain an indicators array")
    rows = payload["indicators"]
    if not 1 <= len(rows) <= maximum:
        raise ValidationError(f"threat feed must contain 1 to {maximum} indicators")
    source = redact_text(clean_text(payload.get("source", "local-import"), "source", 80, 1), 80)
    inserted = 0
    duplicates = 0
    now = now_utc()
    for row in rows:
        if not isinstance(row, dict):
            raise ValidationError("each threat indicator must be a JSON object")
        kind, value = normalize_indicator(row.get("indicator_type"), row.get("value"))
        confidence = row.get("confidence", 50)
        if isinstance(confidence, bool) or not isinstance(confidence, int) or not 0 <= confidence <= 100:
            raise ValidationError("confidence must be an integer from 0 to 100")
        description = redact_text(clean_text(row.get("description", "Imported indicator"),
                                             "description", 500), 500)
        result = connection.execute(
            "INSERT OR IGNORE INTO threat_indicators(id,tenant_id,indicator_type,value,confidence," 
            "source,description,created_at) VALUES(?,?,?,?,?,?,?,?)",
            (new_id("ioc"), tenant_id, kind, value, confidence, source, description, now),
        )
        if result.rowcount:
            inserted += 1
        else:
            duplicates += 1
    return {"inserted": inserted, "duplicates": duplicates}


def import_stix(connection: sqlite3.Connection, tenant_id: str, payload: Any,
                 maximum: int = 5000) -> dict[str, Any]:
    """Import a STIX 2.1 bundle using only exact supported IOC patterns."""
    converted = parse_stix_bundle(payload, maximum)
    result = import_json(connection, tenant_id, converted, maximum)
    result["skipped_objects"] = converted["skipped_objects"]
    result["bundle_id"] = converted["bundle_id"]
    return result


def import_csv(connection: sqlite3.Connection, tenant_id: str, text: str,
                maximum: int = 5000) -> dict[str, int]:
    if len(text) > 1_000_000:
        raise ValidationError("threat feed CSV exceeds 1 MB")
    try:
        reader = csv.DictReader(io.StringIO(text, newline=""), strict=True)
        if not reader.fieldnames or not {"indicator_type", "value"}.issubset(reader.fieldnames):
            raise ValidationError("CSV header must include indicator_type and value")
        indicators = []
        for row in reader:
            if len(indicators) >= maximum:
                raise ValidationError("CSV feed exceeds the indicator limit")
            indicators.append({
                "indicator_type": row.get("indicator_type"),
                "value": row.get("value"),
                "confidence": int(row.get("confidence") or 50),
                "description": row.get("description") or "Imported CSV indicator",
            })
    except (csv.Error, ValueError) as error:
        if isinstance(error, ValidationError):
            raise
        raise ValidationError("CSV feed is malformed") from error
    return import_json(connection, tenant_id, {"source": "csv-import", "indicators": indicators}, maximum)


def match_event(connection: sqlite3.Connection, tenant_id: str, normalized: dict[str, Any]) -> list[dict[str, Any]]:
    candidates: set[tuple[str, str]] = set()
    for field in ("source_ip", "destination_ip"):
        value = normalized.get(field)
        if value:
            try:
                parsed = ipaddress.ip_address(value)
            except ValueError:
                continue
            candidates.add((f"ipv{parsed.version}", str(parsed)))
    attrs = normalized.get("attributes", {})
    if isinstance(attrs, dict):
        raw_hash = attrs.get("sha256")
        if isinstance(raw_hash, str) and re.fullmatch(r"[a-fA-F0-9]{64}", raw_hash):
            candidates.add(("sha256", raw_hash.lower()))
        domain = attrs.get("domain")
        if isinstance(domain, str):
            candidates.add(("domain", domain.lower().rstrip(".")))
    matches = []
    for kind, value in candidates:
        row = connection.execute(
            "SELECT indicator_type,value,confidence,source,description FROM threat_indicators "
            "WHERE tenant_id=? AND indicator_type=? AND value=?",
            (tenant_id, kind, value),
        ).fetchone()
        if row:
            matches.append(dict(row))
    return matches


def all_indicators(connection: sqlite3.Connection, tenant_id: str, limit: int = 500) -> list[dict[str, Any]]:
    rows = connection.execute(
        "SELECT id,indicator_type,value,confidence,source,description,created_at "
        "FROM threat_indicators WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?",
        (tenant_id, min(max(limit, 1), 1000)),
    )
    return [dict(row) for row in rows]
