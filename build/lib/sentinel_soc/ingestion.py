"""Bounded event ingestion, deduplication, enrichment, and detection dispatch."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

from .audit import record_audit
from .identity import Principal, require_role
from .intel import match_event
from .parsers import NormalizedEvent, parse_connector_record
from .rules import Detection, evaluate, save_detection
from .sanitize import safe_json
from .util import new_id, now_utc
from .validation import ValidationError


class IngestionLimitError(RuntimeError):
    pass


def ingest_batch(connection: sqlite3.Connection, principal: Principal, records: Any,
                 request_id: str, max_events: int, per_minute: int,
                 default_source_id: str = "source-synthetic") -> dict[str, Any]:
    require_role(principal, "analyst")
    if not isinstance(records, list) or not records:
        raise ValidationError("events must be a non-empty array")
    if len(records) > max_events:
        raise ValidationError(f"events array exceeds the {max_events} event batch limit")
    minute = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M")
    bucket = connection.execute(
        "SELECT event_count FROM ingestion_buckets WHERE tenant_id=? AND minute=?",
        (principal.tenant_id, minute),
    ).fetchone()
    current = bucket["event_count"] if bucket else 0
    if current + len(records) > per_minute:
        raise IngestionLimitError("tenant ingestion rate limit exceeded")
    connection.execute(
        "INSERT INTO ingestion_buckets(tenant_id,minute,event_count) VALUES(?,?,?) "
        "ON CONFLICT(tenant_id,minute) DO UPDATE SET event_count=event_count+excluded.event_count",
        (principal.tenant_id, minute, len(records)),
    )
    accepted = 0
    duplicates = 0
    alerts: set[str] = set()
    rejected: list[dict[str, Any]] = []
    for index, record in enumerate(records):
        try:
            parsed = parse_connector_record(record, default_source_id)
            if parsed.source_id != default_source_id:
                raise ValidationError("source_id must match the connector that submitted this record")
            source = connection.execute(
                "SELECT id FROM sources WHERE tenant_id=? AND id=? AND enabled=1",
                (principal.tenant_id, parsed.source_id),
            ).fetchone()
            if source is None:
                raise ValidationError("source_id is not an enabled connector for this organization")
            existing = connection.execute(
                "SELECT id FROM events WHERE tenant_id=? AND fingerprint=?",
                (principal.tenant_id, parsed.fingerprint),
            ).fetchone()
            if existing:
                duplicates += 1
                continue
            event_id = new_id("evt")
            normalized = dict(parsed.normalized)
            matches = match_event(connection, principal.tenant_id, normalized)
            if matches:
                normalized["threat_matches"] = matches
            connection.execute(
                "INSERT INTO events(id,tenant_id,source_id,fingerprint,occurred_at,event_type,severity," 
                "actor,source_ip,destination_ip,outcome,country,raw_json,normalized_json,inserted_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (event_id, principal.tenant_id, parsed.source_id, parsed.fingerprint, parsed.occurred_at,
                 parsed.event_type, parsed.severity, parsed.actor, parsed.source_ip,
                 parsed.destination_ip, parsed.outcome, parsed.country, safe_json(parsed.raw),
                 json.dumps(normalized, ensure_ascii=False, sort_keys=True), now_utc()),
            )
            accepted += 1
            event_view = {
                "occurred_at": parsed.occurred_at, "event_type": parsed.event_type,
                "actor": parsed.actor, "country": parsed.country,
            }
            for detection in evaluate(connection, principal.tenant_id, event_id, event_view, matches):
                alert_id = save_detection(connection, principal.tenant_id, detection)
                alerts.add(alert_id)
        except ValidationError as error:
            rejected.append({"index": index, "error": str(error)})
    record_audit(
        connection, principal, principal.tenant_id, "events.ingested", "event_batch",
        request_id, request_id,
        {"accepted": accepted, "duplicates": duplicates, "rejected": len(rejected),
         "alert_count": len(alerts)},
    )
    return {"accepted": accepted, "duplicates": duplicates, "rejected": rejected,
            "alert_ids": sorted(alerts)}


def ingest_jsonl(connection: sqlite3.Connection, principal: Principal, text: str,
                 request_id: str, max_events: int, per_minute: int,
                 source_id: str = "source-synthetic") -> dict[str, Any]:
    if not isinstance(text, str) or len(text.encode("utf-8")) > 2_000_000:
        raise ValidationError("JSON Lines feed must be text smaller than 2 MB")
    records = []
    for index, line in enumerate(text.splitlines()):
        if not line.strip():
            continue
        if len(records) >= max_events:
            raise ValidationError("connector feed exceeds the configured event batch limit")
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError as error:
            raise ValidationError(f"JSON Lines record {index + 1} is malformed") from error
    return ingest_batch(connection, principal, records, request_id, max_events, per_minute, source_id)


def event_search(connection: sqlite3.Connection, tenant_id: str, filters: dict[str, Any],
                 limit: int = 100) -> list[dict[str, Any]]:
    clauses = ["tenant_id=?"]
    values: list[Any] = [tenant_id]
    for field in ("event_type", "actor", "severity", "outcome"):
        value = filters.get(field)
        if value:
            clauses.append(f"{field}=?")
            values.append(str(value)[:160])
    since = filters.get("since")
    if since:
        clauses.append("occurred_at>=?")
        values.append(str(since)[:64])
    rows = connection.execute(
        "SELECT id,source_id,occurred_at,event_type,severity,actor,source_ip,destination_ip," 
        "outcome,country,normalized_json FROM events WHERE " + " AND ".join(clauses) +
        " ORDER BY occurred_at DESC LIMIT ?", (*values, min(max(limit, 1), 500)),
    )
    return [dict(row) | {"normalized": json.loads(row["normalized_json"])} for row in rows]


def event_detail(connection: sqlite3.Connection, tenant_id: str, event_id: str) -> dict[str, Any] | None:
    row = connection.execute(
        "SELECT * FROM events WHERE tenant_id=? AND id=?", (tenant_id, event_id)
    ).fetchone()
    if row is None:
        return None
    result = dict(row)
    result["raw"] = json.loads(result.pop("raw_json"))
    result["normalized"] = json.loads(result.pop("normalized_json"))
    return result
