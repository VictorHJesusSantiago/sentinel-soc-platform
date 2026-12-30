"""Tenant connector registry and input adapters for bounded defensive event feeds."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any

from .audit import record_audit
from .identity import Principal, require_role
from .ingestion import ingest_batch, ingest_jsonl
from .util import new_id, now_utc
from .validation import ValidationError, clean_text, identifier


@dataclass(frozen=True, slots=True)
class ConnectorType:
    kind: str
    label: str
    payload_type: str
    max_record_bytes: int


CONNECTOR_TYPES = {
    "json": ConnectorType("json", "Normalized JSON event batch", "application/json", 16_384),
    "jsonl": ConnectorType("jsonl", "JSON Lines event feed", "application/x-ndjson", 16_384),
    "syslog": ConnectorType("syslog", "RFC3164 or RFC5424 syslog text", "text/plain", 5000),
    "cef": ConnectorType("cef", "Common Event Format security feed", "text/plain", 16_384),
    "leef": ConnectorType("leef", "Log Event Extended Format security feed", "text/plain", 16_384),
    "apache": ConnectorType("apache", "Apache combined access log feed", "text/plain", 16_384),
    "cloudtrail": ConnectorType("cloudtrail", "AWS CloudTrail JSON event feed", "application/json", 16_384),
    "kubernetes_audit": ConnectorType("kubernetes_audit", "Kubernetes audit.k8s.io JSON feed", "application/json", 16_384),
    "suricata_eve": ConnectorType("suricata_eve", "Suricata EVE JSON event feed", "application/json", 16_384),
    "zeek": ConnectorType("zeek", "Zeek JSON network log feed", "application/json", 16_384),
    "opentelemetry": ConnectorType("opentelemetry", "OpenTelemetry Logs JSON feed", "application/json", 16_384),
    "windows_event_xml": ConnectorType("windows_event_xml", "Windows Event XML feed", "application/xml", 16_384),
    "gcp_audit": ConnectorType("gcp_audit", "Google Cloud Audit Logs JSON feed", "application/json", 16_384),
    "azure_activity": ConnectorType("azure_activity", "Azure Activity Log JSON feed", "application/json", 16_384),
    "ocsf": ConnectorType("ocsf", "Open Cybersecurity Schema Framework JSON feed", "application/json", 16_384),
}


def connector_catalog() -> list[dict[str, Any]]:
    return [
        {"kind": item.kind, "label": item.label, "payload_type": item.payload_type,
         "max_record_bytes": item.max_record_bytes}
        for item in CONNECTOR_TYPES.values()
    ]


def register_connector(connection: sqlite3.Connection, principal: Principal, name: str,
                       kind: str, request_id: str) -> dict[str, Any]:
    require_role(principal, "tenant_admin")
    safe_name = clean_text(name, "connector name", 100, 3)
    if not isinstance(kind, str) or kind not in CONNECTOR_TYPES:
        raise ValidationError("connector kind is not listed in the defensive connector catalog")
    source_id = new_id("src")
    created_at = now_utc()
    connection.execute(
        "INSERT INTO sources(id,tenant_id,name,kind,created_at) VALUES(?,?,?,?,?)",
        (source_id, principal.tenant_id, safe_name, kind, created_at),
    )
    record_audit(connection, principal, principal.tenant_id, "connector.created", "source",
                 source_id, request_id, {"name": safe_name, "kind": kind})
    return {"id": source_id, "name": safe_name, "kind": kind, "enabled": True,
            "created_at": created_at}


def list_connectors(connection: sqlite3.Connection, tenant_id: str) -> list[dict[str, Any]]:
    rows = connection.execute(
        "SELECT s.id,s.name,s.kind,s.enabled,s.created_at,COUNT(e.id) event_count," 
        "MAX(e.occurred_at) last_event FROM sources s LEFT JOIN events e "
        "ON e.source_id=s.id AND e.tenant_id=s.tenant_id WHERE s.tenant_id=? "
        "GROUP BY s.id ORDER BY s.created_at,s.name", (tenant_id,),
    )
    return [dict(row) for row in rows]


def connector_record_batch(kind: str, records: Any, max_events: int) -> list[Any]:
    if kind not in CONNECTOR_TYPES:
        raise ValidationError("connector kind is unsupported")
    if not isinstance(records, list) or not records:
        raise ValidationError("connector records must be a non-empty array")
    if len(records) > max_events:
        raise ValidationError(f"connector batch exceeds {max_events} records")
    normalized = []
    max_bytes = CONNECTOR_TYPES[kind].max_record_bytes
    for index, record in enumerate(records):
        if kind in {"syslog", "cef", "leef", "apache", "windows_event_xml"}:
            if not isinstance(record, str):
                raise ValidationError(f"{kind} record {index + 1} exceeds its size limit")
            try:
                record_bytes = len(record.encode("utf-8", errors="strict"))
            except UnicodeEncodeError as error:
                raise ValidationError(f"{kind} record {index + 1} must contain valid Unicode") from error
            if record_bytes > max_bytes:
                raise ValidationError(f"{kind} record {index + 1} exceeds its size limit")
            normalized.append(record)
        else:
            if kind == "jsonl" and isinstance(record, str):
                try:
                    record_bytes = len(record.encode("utf-8", errors="strict"))
                except UnicodeEncodeError as error:
                    raise ValidationError(f"JSON Lines record {index + 1} must contain valid Unicode") from error
                if record_bytes > max_bytes:
                    raise ValidationError(f"JSON Lines record {index + 1} exceeds its size limit")
                try:
                    record = json.loads(record)
                except json.JSONDecodeError as error:
                    raise ValidationError(f"JSON Lines record {index + 1} is malformed") from error
            else:
                try:
                    record_bytes = len(json.dumps(record, ensure_ascii=False).encode("utf-8", errors="strict"))
                except (TypeError, ValueError, UnicodeEncodeError) as error:
                    raise ValidationError(f"JSON event {index + 1} is malformed") from error
                if record_bytes > max_bytes:
                    raise ValidationError(f"JSON event {index + 1} exceeds its size limit")
            if not isinstance(record, dict):
                raise ValidationError(f"JSON event {index + 1} must be an object")
            normalized.append(record)
    return normalized


def ingest_from_connector(connection: sqlite3.Connection, principal: Principal, connector_id: str,
                          records: Any, request_id: str, max_events: int,
                          per_minute: int) -> dict[str, Any]:
    require_role(principal, "analyst")
    source_id = identifier(connector_id, "connector_id")
    source = connection.execute(
        "SELECT id,kind,enabled FROM sources WHERE tenant_id=? AND id=?",
        (principal.tenant_id, source_id),
    ).fetchone()
    if source is None or not source["enabled"]:
        raise LookupError("enabled connector was not found in this organization")
    batch = connector_record_batch(source["kind"], records, max_events)
    for record in batch:
        if isinstance(record, dict):
            submitted_source = record.get("source_id")
            if submitted_source is not None and submitted_source != source_id:
                raise ValidationError("source_id must match the connector that submitted this record")
            record["source_id"] = source_id
    return ingest_batch(connection, principal, batch, request_id, max_events, per_minute, source_id)


def ingest_jsonl_from_connector(connection: sqlite3.Connection, principal: Principal,
                                 connector_id: str, text: str, request_id: str,
                                 max_events: int, per_minute: int) -> dict[str, Any]:
    source_id = identifier(connector_id, "connector_id")
    source = connection.execute(
        "SELECT kind,enabled FROM sources WHERE tenant_id=? AND id=?",
        (principal.tenant_id, source_id),
    ).fetchone()
    if source is None or source["kind"] != "jsonl" or not source["enabled"]:
        raise LookupError("enabled JSON Lines connector was not found in this organization")
    return ingest_jsonl(connection, principal, text, request_id, max_events, per_minute, source_id)


def disable_connector(connection: sqlite3.Connection, principal: Principal,
                      connector_id: str, request_id: str) -> dict[str, Any]:
    require_role(principal, "tenant_admin")
    source_id = identifier(connector_id, "connector_id")
    row = connection.execute(
        "SELECT enabled FROM sources WHERE tenant_id=? AND id=?", (principal.tenant_id, source_id)
    ).fetchone()
    if row is None:
        raise LookupError("connector was not found")
    if source_id == "source-synthetic":
        raise ValidationError("the reserved synthetic source cannot be disabled")
    connection.execute(
        "UPDATE sources SET enabled=0 WHERE tenant_id=? AND id=?", (principal.tenant_id, source_id)
    )
    record_audit(connection, principal, principal.tenant_id, "connector.disabled", "source",
                 source_id, request_id, {"was_enabled": bool(row["enabled"])})
    return {"id": source_id, "enabled": False}
