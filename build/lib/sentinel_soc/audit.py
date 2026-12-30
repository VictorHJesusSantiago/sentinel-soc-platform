"""Append-only audit helpers and safe request correlation metadata."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from .identity import Principal
from .sanitize import redact_object
from .util import canonical_json, now_utc
from .validation import clean_text


def record_audit(connection: sqlite3.Connection, principal: Principal | None, tenant_id: str,
                 action: str, object_type: str, object_id: str, request_id: str,
                 details: dict[str, Any] | None = None) -> int:
    action_name = clean_text(action, "audit action", 80, 1)
    type_name = clean_text(object_type, "audit object type", 80, 1)
    identifier = clean_text(object_id, "audit object id", 160, 1)
    correlation = clean_text(request_id, "request id", 80, 1)
    safe_details = redact_object(details or {})
    result = connection.execute(
        "INSERT INTO audit_log(tenant_id,actor_id,action,object_type,object_id,request_id," 
        "details_json,created_at) VALUES(?,?,?,?,?,?,?,?)",
        (tenant_id, principal.id if principal else None, action_name, type_name, identifier,
         correlation, canonical_json(safe_details), now_utc()),
    )
    return int(result.lastrowid)


def list_audit(connection: sqlite3.Connection, tenant_id: str, limit: int = 100,
               before_id: int | None = None) -> list[dict[str, Any]]:
    bounded = min(max(limit, 1), 500)
    if before_id is None:
        rows = connection.execute(
            "SELECT a.*,u.username actor FROM audit_log a LEFT JOIN users u ON u.id=a.actor_id "
            "WHERE a.tenant_id=? ORDER BY a.id DESC LIMIT ?", (tenant_id, bounded),
        )
    else:
        rows = connection.execute(
            "SELECT a.*,u.username actor FROM audit_log a LEFT JOIN users u ON u.id=a.actor_id "
            "WHERE a.tenant_id=? AND a.id<? ORDER BY a.id DESC LIMIT ?",
            (tenant_id, before_id, bounded),
        )
    result = []
    for row in rows:
        item = dict(row)
        item["details"] = json.loads(item.pop("details_json"))
        result.append(item)
    return result


def verify_audit_shape(entry: dict[str, Any]) -> bool:
    expected = {"id", "tenant_id", "actor_id", "action", "object_type", "object_id",
                "request_id", "details_json", "created_at"}
    if not expected.issubset(entry):
        return False
    if len(str(entry["action"])) > 80 or len(str(entry["object_id"])) > 160:
        return False
    try:
        details = json.loads(entry["details_json"])
    except (json.JSONDecodeError, TypeError):
        return False
    if not isinstance(details, dict):
        return False
    return redact_object(details) == details


def audit_summary(connection: sqlite3.Connection, tenant_id: str) -> dict[str, Any]:
    row = connection.execute(
        "SELECT COUNT(*) total,MAX(created_at) newest,MIN(created_at) oldest "
        "FROM audit_log WHERE tenant_id=?", (tenant_id,),
    ).fetchone()
    actions = connection.execute(
        "SELECT action,COUNT(*) count FROM audit_log WHERE tenant_id=? "
        "GROUP BY action ORDER BY count DESC,action LIMIT 12", (tenant_id,),
    )
    return {"total": row["total"], "newest": row["newest"], "oldest": row["oldest"],
            "actions": [dict(item) for item in actions]}


def safe_request_id(raw_value: str | None, generated: str) -> str:
    if not raw_value:
        return generated
    value = raw_value.strip()
    if not 8 <= len(value) <= 80 or any(not (char.isalnum() or char in "-_") for char in value):
        return generated
    return value


def audit_json(entry: dict[str, Any]) -> str:
    clean = redact_object(entry)
    return json.dumps(clean, ensure_ascii=False, separators=(",", ":"))


def export_jsonl(connection: sqlite3.Connection, tenant_id: str, limit: int = 1000) -> str:
    """Export a bounded tenant-only audit slice as safe newline-delimited JSON."""
    items = list_audit(connection, tenant_id, min(max(limit, 1), 5000))
    chronological = reversed(items)
    return "".join(audit_json(item) + "\n" for item in chronological)


def action_counts(connection: sqlite3.Connection, tenant_id: str,
                  since: str | None = None) -> list[dict[str, Any]]:
    """Summarize tenant action volume without returning raw audit details."""
    if since is None:
        rows = connection.execute(
            "SELECT action,object_type,COUNT(*) count,MAX(created_at) latest "
            "FROM audit_log WHERE tenant_id=? GROUP BY action,object_type "
            "ORDER BY count DESC,action LIMIT 100", (tenant_id,),
        )
    else:
        rows = connection.execute(
            "SELECT action,object_type,COUNT(*) count,MAX(created_at) latest "
            "FROM audit_log WHERE tenant_id=? AND created_at>=? "
            "GROUP BY action,object_type ORDER BY count DESC,action LIMIT 100",
            (tenant_id, since[:64]),
        )
    return [dict(row) for row in rows]


def recent_audit_validation(connection: sqlite3.Connection, tenant_id: str,
                            limit: int = 200) -> dict[str, Any]:
    """Check recent audit row shape and secret redaction for operator diagnostics."""
    rows = connection.execute(
        "SELECT * FROM audit_log WHERE tenant_id=? ORDER BY id DESC LIMIT ?",
        (tenant_id, min(max(limit, 1), 1000)),
    )
    inspected = 0
    malformed = []
    for row in rows:
        entry = dict(row)
        inspected += 1
        if not verify_audit_shape(entry):
            malformed.append(entry["id"])
    return {"inspected": inspected, "invalid_ids": malformed,
            "valid": not malformed,
            "note": "This checks row shape and redaction, not tamper-proof signatures."}
