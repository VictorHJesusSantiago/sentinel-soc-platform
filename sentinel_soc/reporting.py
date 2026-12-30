"""Bounded, redacted case-report snapshots with a reproducible content digest."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

from .sanitize import redact_object
from .util import canonical_json, now_utc
from .validation import identifier


REPORT_VERSION = 1
MAX_REPORT_BYTES = 5_000_000
MAX_COMMENTS = 500
MAX_ATTACHMENTS = 500
MAX_TIMELINE = 1_000
MAX_PLAYBOOK_RUNS = 100
MAX_ALERT_EVENTS = 1_000


def build_case_report(connection: sqlite3.Connection, tenant_id: str, case_id: str,
                      generated_at: str | None = None) -> dict[str, Any] | None:
    """Build a tenant-scoped report without reading attachment contents or raw logs."""
    safe_case_id = identifier(case_id, "case_id")
    if not isinstance(tenant_id, str) or not tenant_id or len(tenant_id) > 160:
        raise ValueError("tenant id must be bounded non-empty text")
    case_row = connection.execute(
        "SELECT c.id,c.tenant_id,c.alert_id,c.title,c.status,c.priority,c.assignee_id,"
        "u.username assignee,c.summary,c.created_by,c.created_at,c.updated_at "
        "FROM cases c LEFT JOIN users u ON u.id=c.assignee_id AND u.tenant_id=c.tenant_id "
        "WHERE c.tenant_id=? AND c.id=?", (tenant_id, safe_case_id),
    ).fetchone()
    if case_row is None:
        return None
    case = dict(case_row)
    comments, comments_total = _comments(connection, tenant_id, safe_case_id)
    attachments, attachments_total = _attachments(connection, tenant_id, safe_case_id)
    timeline, timeline_total = _timeline(connection, tenant_id, safe_case_id)
    playbooks, playbooks_total = _playbooks(connection, tenant_id, safe_case_id)
    alert, alert_event_total = _alert(connection, tenant_id, case.get("alert_id"))
    report: dict[str, Any] = {
        "report_version": REPORT_VERSION,
        "generated_at": generated_at or now_utc(),
        "tenant_id": tenant_id,
        "case": case,
        "alert": alert,
        "timeline": timeline,
        "comments": comments,
        "attachments": attachments,
        "playbook_runs": playbooks,
        "collection_status": {
            "timeline": _collection_status(timeline_total, len(timeline)),
            "comments": _collection_status(comments_total, len(comments)),
            "attachments": _collection_status(attachments_total, len(attachments)),
            "playbook_runs": _collection_status(playbooks_total, len(playbooks)),
            "alert_events": _collection_status(alert_event_total, len(alert["events"]) if alert else 0),
        },
    }
    safe_report = redact_object(report, maximum_list_items=MAX_TIMELINE)
    encoded = canonical_json(safe_report).encode("utf-8", errors="strict")
    if len(encoded) > MAX_REPORT_BYTES:
        raise ValueError("case report exceeds the 5 MB export limit")
    digest = hashlib.sha256(encoded).hexdigest()
    safe_report["report_integrity"] = {
        "algorithm": "SHA-256",
        "digest": digest,
        "covered_fields": "all report fields except report_integrity",
        "meaning": "content checksum, not a digital signature",
    }
    return safe_report


def serialize_case_report(report: dict[str, Any]) -> str:
    """Return stable JSON text for downloads and downstream evidence handling."""
    if not isinstance(report, dict) or report.get("report_version") != REPORT_VERSION:
        raise ValueError("case report format is unsupported")
    text = canonical_json(redact_object(report, maximum_list_items=MAX_TIMELINE))
    if len(text.encode("utf-8", errors="strict")) > MAX_REPORT_BYTES:
        raise ValueError("case report exceeds the 5 MB export limit")
    return text + "\n"


def _comments(connection: sqlite3.Connection, tenant_id: str,
              case_id: str) -> tuple[list[dict[str, Any]], int]:
    total = _count(connection, "case_comments", tenant_id, case_id)
    rows = connection.execute(
        "SELECT cc.id,u.username author,cc.body,cc.created_at FROM case_comments cc "
        "JOIN users u ON u.id=cc.author_id AND u.tenant_id=cc.tenant_id "
        "WHERE cc.tenant_id=? AND cc.case_id=? ORDER BY cc.created_at,cc.id LIMIT ?",
        (tenant_id, case_id, MAX_COMMENTS),
    )
    return [redact_object(dict(row)) for row in rows], total


def _attachments(connection: sqlite3.Connection, tenant_id: str,
                 case_id: str) -> tuple[list[dict[str, Any]], int]:
    total = _count(connection, "attachments", tenant_id, case_id)
    rows = connection.execute(
        "SELECT id,filename,media_type,size,sha256,created_at FROM attachments "
        "WHERE tenant_id=? AND case_id=? ORDER BY created_at,id LIMIT ?",
        (tenant_id, case_id, MAX_ATTACHMENTS),
    )
    return [redact_object(dict(row)) for row in rows], total


def _timeline(connection: sqlite3.Connection, tenant_id: str,
              case_id: str) -> tuple[list[dict[str, Any]], int]:
    total = _count(connection, "timeline", tenant_id, case_id)
    rows = connection.execute(
        "SELECT t.id,t.kind,t.summary,t.evidence_json,t.created_at,u.username actor "
        "FROM timeline t LEFT JOIN users u ON u.id=t.actor_id AND u.tenant_id=t.tenant_id "
        "WHERE t.tenant_id=? AND t.case_id=? ORDER BY t.created_at,t.id LIMIT ?",
        (tenant_id, case_id, MAX_TIMELINE),
    )
    result = []
    for row in rows:
        entry = dict(row)
        raw_evidence = entry.pop("evidence_json")
        try:
            evidence = json.loads(raw_evidence)
        except (json.JSONDecodeError, TypeError):
            evidence = {"validation": "malformed evidence was omitted"}
        entry["evidence"] = redact_object(evidence)
        result.append(redact_object(entry))
    return result, total


def _playbooks(connection: sqlite3.Connection, tenant_id: str,
               case_id: str) -> tuple[list[dict[str, Any]], int]:
    total = connection.execute(
        "SELECT COUNT(*) FROM playbook_runs WHERE tenant_id=? AND case_id=?",
        (tenant_id, case_id),
    ).fetchone()[0]
    rows = connection.execute(
        "SELECT id,playbook_id,status,result_json,created_at FROM playbook_runs "
        "WHERE tenant_id=? AND case_id=? ORDER BY created_at,id LIMIT ?",
        (tenant_id, case_id, MAX_PLAYBOOK_RUNS),
    )
    result = []
    for row in rows:
        entry = dict(row)
        raw_result = entry.pop("result_json")
        try:
            playbook_result = json.loads(raw_result)
        except (json.JSONDecodeError, TypeError):
            playbook_result = {"validation": "malformed result was omitted"}
        entry["result"] = redact_object(playbook_result)
        result.append(redact_object(entry))
    return result, int(total)


def _alert(connection: sqlite3.Connection, tenant_id: str,
           alert_id: str | None) -> tuple[dict[str, Any] | None, int]:
    if not alert_id:
        return None, 0
    row = connection.execute(
        "SELECT a.id,a.rule_id,a.rule_version,a.title,a.severity,a.status,a.summary,"
        "a.first_seen,a.last_seen,a.created_at,a.updated_at,r.name rule_name "
        "FROM alerts a JOIN rules r ON r.tenant_id=a.tenant_id AND r.id=a.rule_id "
        "AND r.version=a.rule_version WHERE a.tenant_id=? AND a.id=?",
        (tenant_id, alert_id),
    ).fetchone()
    if row is None:
        return None, 0
    total = connection.execute(
        "SELECT COUNT(*) FROM alert_events WHERE tenant_id=? AND alert_id=?",
        (tenant_id, alert_id),
    ).fetchone()[0]
    events = connection.execute(
        "SELECT e.id,e.occurred_at,e.event_type,e.severity,e.actor,e.source_ip,e.country "
        "FROM alert_events ae JOIN events e ON e.id=ae.event_id AND e.tenant_id=ae.tenant_id "
        "WHERE ae.tenant_id=? AND ae.alert_id=? ORDER BY e.occurred_at,e.id LIMIT ?",
        (tenant_id, alert_id, MAX_ALERT_EVENTS),
    )
    alert = dict(row)
    alert["events"] = [redact_object(dict(event)) for event in events]
    return redact_object(alert), int(total)


def _count(connection: sqlite3.Connection, table: str, tenant_id: str, case_id: str) -> int:
    allowed_tables = {"case_comments", "attachments", "timeline"}
    if table not in allowed_tables:
        raise ValueError("report count table is not allowlisted")
    row = connection.execute(
        f"SELECT COUNT(*) FROM {table} WHERE tenant_id=? AND case_id=?",
        (tenant_id, case_id),
    ).fetchone()
    return int(row[0])


def _collection_status(total: int, included: int) -> dict[str, Any]:
    return {"total": int(total), "included": included, "truncated": int(total) > included}
