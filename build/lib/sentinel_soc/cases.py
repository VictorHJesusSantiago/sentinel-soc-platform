"""Alert triage, case assignment, comments, secure attachments, and evidence timeline."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

from .audit import record_audit
from .identity import AuthorizationError, Principal, require_role
from .sanitize import redact_csv, redact_text, safe_filename, safe_json
from .util import canonical_json, new_id, now_utc
from .validation import ValidationError, clean_text, identifier


CASE_STATES = {"open", "investigating", "contained", "resolved", "closed"}
ALERT_STATES = {"new", "triaged", "closed", "false_positive"}
PRIORITIES = {"low", "medium", "high", "critical"}
ALLOWED_ATTACHMENT_TYPES = {
    ".txt": "text/plain", ".json": "application/json", ".csv": "text/csv",
}


def list_alerts(connection: sqlite3.Connection, tenant_id: str, status: str | None = None,
                limit: int = 100) -> list[dict[str, Any]]:
    bounded = min(max(limit, 1), 500)
    if status:
        if status not in ALERT_STATES:
            raise ValidationError("alert status filter is invalid")
        rows = connection.execute(
            "SELECT a.*,r.name rule_name,(SELECT id FROM cases c WHERE c.tenant_id=a.tenant_id "
            "AND c.alert_id=a.id) case_id,(SELECT COUNT(*) FROM alert_events e "
            "WHERE e.alert_id=a.id) evidence_count FROM alerts a JOIN rules r "
            "ON r.tenant_id=a.tenant_id AND r.id=a.rule_id AND r.version=a.rule_version "
            "WHERE a.tenant_id=? AND a.status=? ORDER BY a.updated_at DESC LIMIT ?",
            (tenant_id, status, bounded),
        )
    else:
        rows = connection.execute(
            "SELECT a.*,r.name rule_name,(SELECT id FROM cases c WHERE c.tenant_id=a.tenant_id "
            "AND c.alert_id=a.id) case_id,(SELECT COUNT(*) FROM alert_events e "
            "WHERE e.alert_id=a.id) evidence_count FROM alerts a JOIN rules r "
            "ON r.tenant_id=a.tenant_id AND r.id=a.rule_id AND r.version=a.rule_version "
            "WHERE a.tenant_id=? ORDER BY a.updated_at DESC LIMIT ?", (tenant_id, bounded),
        )
    return [dict(row) for row in rows]


def alert_detail(connection: sqlite3.Connection, tenant_id: str, alert_id: str) -> dict[str, Any] | None:
    alert = connection.execute(
        "SELECT a.*,r.name rule_name,r.description rule_description FROM alerts a JOIN rules r "
        "ON r.tenant_id=a.tenant_id AND r.id=a.rule_id AND r.version=a.rule_version "
        "WHERE a.tenant_id=? AND a.id=?", (tenant_id, alert_id),
    ).fetchone()
    if alert is None:
        return None
    result = dict(alert)
    result["events"] = [dict(row) for row in connection.execute(
        "SELECT e.id,e.occurred_at,e.event_type,e.severity,e.actor,e.source_ip,e.country "
        "FROM alert_events ae JOIN events e ON e.id=ae.event_id "
        "WHERE ae.tenant_id=? AND ae.alert_id=? ORDER BY e.occurred_at",
        (tenant_id, alert_id),
    )]
    result["case"] = dict(row) if (row := connection.execute(
        "SELECT id,status,priority,assignee_id FROM cases WHERE tenant_id=? AND alert_id=?",
        (tenant_id, alert_id),
    ).fetchone()) else None
    return result


def triage_alert(connection: sqlite3.Connection, principal: Principal, alert_id: str,
                 status: str, request_id: str) -> dict[str, Any]:
    require_role(principal, "analyst")
    safe_id = identifier(alert_id, "alert_id")
    if status not in ALERT_STATES - {"new"}:
        raise ValidationError("alert status must be triaged, false_positive or closed")
    if status == "closed":
        require_role(principal, "responder")
    row = connection.execute(
        "SELECT status FROM alerts WHERE tenant_id=? AND id=?", (principal.tenant_id, safe_id)
    ).fetchone()
    if row is None:
        raise LookupError("alert was not found")
    if row["status"] == "closed" and status != "closed":
        raise ValidationError("closed alerts cannot be reopened; open a case with new evidence")
    now = now_utc()
    connection.execute(
        "UPDATE alerts SET status=?,updated_at=? WHERE tenant_id=? AND id=?",
        (status, now, principal.tenant_id, safe_id),
    )
    record_audit(connection, principal, principal.tenant_id, "alert.triaged", "alert", safe_id,
                 request_id, {"from": row["status"], "to": status})
    return {"id": safe_id, "status": status, "updated_at": now}


def create_case(connection: sqlite3.Connection, principal: Principal, title: str, summary: str,
                priority: str, request_id: str, alert_id: str | None = None) -> dict[str, Any]:
    require_role(principal, "analyst")
    safe_title = redact_text(clean_text(title, "title", 180, 4), 180)
    safe_summary = redact_text(clean_text(summary, "summary", 4000, 8), 4000)
    if priority not in PRIORITIES:
        raise ValidationError("priority must be low, medium, high or critical")
    linked_alert = None
    if alert_id:
        safe_alert = identifier(alert_id, "alert_id")
        linked_alert = connection.execute(
            "SELECT id,title,severity,status FROM alerts WHERE tenant_id=? AND id=?",
            (principal.tenant_id, safe_alert),
        ).fetchone()
        if linked_alert is None:
            raise LookupError("alert was not found in this organization")
        already = connection.execute(
            "SELECT id FROM cases WHERE tenant_id=? AND alert_id=?",
            (principal.tenant_id, safe_alert),
        ).fetchone()
        if already:
            raise ValidationError("alert already has a case")
    case_id = new_id("case")
    now = now_utc()
    connection.execute(
        "INSERT INTO cases(id,tenant_id,alert_id,title,status,priority,summary,created_by,created_at," 
        "updated_at) VALUES(?,?,?,?,'open',?,?,?,?,?)",
        (case_id, principal.tenant_id, linked_alert["id"] if linked_alert else None,
         safe_title, priority, safe_summary, principal.id, now, now),
    )
    _timeline(connection, principal, case_id, "case.created", "Case opened", {
        "alert_id": linked_alert["id"] if linked_alert else None,
        "priority": priority,
    })
    if linked_alert:
        connection.execute(
            "UPDATE alerts SET status='triaged',updated_at=? WHERE tenant_id=? AND id=? "
            "AND status='new'", (now, principal.tenant_id, linked_alert["id"]),
        )
        evidence = connection.execute(
            "SELECT event_id FROM alert_events WHERE tenant_id=? AND alert_id=?",
            (principal.tenant_id, linked_alert["id"]),
        )
        for event in evidence:
            _timeline(connection, principal, case_id, "evidence.linked", "Detection event linked", {
                "event_id": event["event_id"], "alert_id": linked_alert["id"],
            })
    record_audit(connection, principal, principal.tenant_id, "case.created", "case", case_id,
                 request_id, {"alert_id": linked_alert["id"] if linked_alert else None})
    return case_detail(connection, principal.tenant_id, case_id) or {}


def assign_case(connection: sqlite3.Connection, principal: Principal, case_id: str,
                 assignee_id: str, request_id: str) -> dict[str, Any]:
    require_role(principal, "analyst")
    safe_case = identifier(case_id, "case_id")
    safe_assignee = identifier(assignee_id, "assignee_id")
    case = _case_row(connection, principal.tenant_id, safe_case)
    if case is None:
        raise LookupError("case was not found")
    user = connection.execute(
        "SELECT id,username,role,active FROM users WHERE tenant_id=? AND id=?",
        (principal.tenant_id, safe_assignee),
    ).fetchone()
    if user is None or not user["active"]:
        raise ValidationError("assignee must be an active user in this organization")
    now = now_utc()
    connection.execute(
        "UPDATE cases SET assignee_id=?,updated_at=? WHERE tenant_id=? AND id=?",
        (safe_assignee, now, principal.tenant_id, safe_case),
    )
    _timeline(connection, principal, safe_case, "case.assigned", "Case assigned", {
        "assignee_id": safe_assignee, "assignee": user["username"],
    })
    record_audit(connection, principal, principal.tenant_id, "case.assigned", "case", safe_case,
                 request_id, {"assignee_id": safe_assignee})
    return {"id": safe_case, "assignee_id": safe_assignee, "assignee": user["username"]}


def transition_case(connection: sqlite3.Connection, principal: Principal, case_id: str,
                    status: str, request_id: str) -> dict[str, Any]:
    require_role(principal, "analyst")
    safe_case = identifier(case_id, "case_id")
    if status not in CASE_STATES:
        raise ValidationError("case status is invalid")
    if status in {"contained", "resolved", "closed"}:
        require_role(principal, "responder")
    row = _case_row(connection, principal.tenant_id, safe_case)
    if row is None:
        raise LookupError("case was not found")
    if not _transition_allowed(row["status"], status):
        raise ValidationError(f"case cannot transition from {row['status']} to {status}")
    now = now_utc()
    connection.execute(
        "UPDATE cases SET status=?,updated_at=? WHERE tenant_id=? AND id=?",
        (status, now, principal.tenant_id, safe_case),
    )
    _timeline(connection, principal, safe_case, "case.status", f"Case status changed to {status}", {
        "from": row["status"], "to": status,
    })
    record_audit(connection, principal, principal.tenant_id, "case.status_changed", "case", safe_case,
                 request_id, {"from": row["status"], "to": status})
    return {"id": safe_case, "status": status, "updated_at": now}


def add_comment(connection: sqlite3.Connection, principal: Principal, case_id: str,
                body: str, request_id: str) -> dict[str, Any]:
    require_role(principal, "analyst")
    safe_case = identifier(case_id, "case_id")
    if _case_row(connection, principal.tenant_id, safe_case) is None:
        raise LookupError("case was not found")
    text = redact_text(clean_text(body, "comment", 4000, 2), 4000)
    comment_id = new_id("cmt")
    now = now_utc()
    connection.execute(
        "INSERT INTO case_comments(id,tenant_id,case_id,author_id,body,created_at) "
        "VALUES(?,?,?,?,?,?)", (comment_id, principal.tenant_id, safe_case, principal.id, text, now),
    )
    _timeline(connection, principal, safe_case, "case.comment", "Analyst comment added", {
        "comment_id": comment_id, "excerpt": text[:240],
    })
    record_audit(connection, principal, principal.tenant_id, "case.comment_added", "case", safe_case,
                 request_id, {"comment_id": comment_id})
    return {"id": comment_id, "body": text, "created_at": now}


def add_attachment(connection: sqlite3.Connection, principal: Principal, case_id: str,
                   filename: str, content: bytes, maximum: int, request_id: str) -> dict[str, Any]:
    require_role(principal, "responder")
    safe_case = identifier(case_id, "case_id")
    if _case_row(connection, principal.tenant_id, safe_case) is None:
        raise LookupError("case was not found")
    if not isinstance(content, bytes) or not 1 <= len(content) <= maximum:
        raise ValidationError(f"attachment must be between 1 and {maximum} bytes")
    safe_name = safe_filename(clean_text(filename, "filename", 240, 1))
    extension = "." + safe_name.rsplit(".", 1)[-1].lower() if "." in safe_name else ""
    media_type = ALLOWED_ATTACHMENT_TYPES.get(extension)
    if media_type is None:
        raise ValidationError("attachments must use .txt, .json or .csv")
    try:
        text = content.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise ValidationError("attachment must be valid UTF-8 text") from error
    if "\x00" in text:
        raise ValidationError("attachment contains a prohibited NUL byte")
    if extension == ".json":
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as error:
            raise ValidationError("JSON attachment is malformed") from error
        text = safe_json(parsed)
    elif extension == ".csv":
        text = redact_csv(text)
    redacted = redact_text(text, maximum)
    safe_content = redacted.encode("utf-8")
    if len(safe_content) > maximum:
        raise ValidationError("redacted attachment exceeds the configured size limit")
    attachment_id = new_id("att")
    now = now_utc()
    digest = hashlib.sha256(safe_content).hexdigest()
    connection.execute(
        "INSERT INTO attachments(id,tenant_id,case_id,uploader_id,filename,media_type,size,sha256," 
        "content,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (attachment_id, principal.tenant_id, safe_case, principal.id, safe_name, media_type,
         len(safe_content), digest, safe_content, now),
    )
    _timeline(connection, principal, safe_case, "evidence.attachment", "Evidence attachment stored", {
        "attachment_id": attachment_id, "filename": safe_name, "sha256": digest,
    })
    record_audit(connection, principal, principal.tenant_id, "attachment.added", "attachment",
                 attachment_id, request_id, {"case_id": safe_case, "sha256": digest})
    return {"id": attachment_id, "filename": safe_name, "media_type": media_type,
            "size": len(safe_content), "sha256": digest, "created_at": now}


def get_attachment(connection: sqlite3.Connection, tenant_id: str,
                   attachment_id: str) -> dict[str, Any] | None:
    row = connection.execute(
        "SELECT id,case_id,filename,media_type,size,sha256,content,created_at "
        "FROM attachments WHERE tenant_id=? AND id=?", (tenant_id, attachment_id),
    ).fetchone()
    return dict(row) if row else None


def case_detail(connection: sqlite3.Connection, tenant_id: str, case_id: str) -> dict[str, Any] | None:
    row = connection.execute(
        "SELECT c.*,u.username assignee,a.title alert_title FROM cases c "
        "LEFT JOIN users u ON u.id=c.assignee_id LEFT JOIN alerts a ON a.id=c.alert_id "
        "WHERE c.tenant_id=? AND c.id=?", (tenant_id, case_id),
    ).fetchone()
    if row is None:
        return None
    result = dict(row)
    result["comments"] = [dict(item) for item in connection.execute(
        "SELECT cc.id,cc.author_id,u.username author,cc.body,cc.created_at "
        "FROM case_comments cc JOIN users u ON u.id=cc.author_id "
        "WHERE cc.tenant_id=? AND cc.case_id=? ORDER BY cc.created_at",
        (tenant_id, case_id),
    )]
    result["attachments"] = [dict(item) for item in connection.execute(
        "SELECT id,filename,media_type,size,sha256,created_at FROM attachments "
        "WHERE tenant_id=? AND case_id=? ORDER BY created_at", (tenant_id, case_id),
    )]
    result["timeline"] = timeline(connection, tenant_id, case_id)
    return result


def list_cases(connection: sqlite3.Connection, tenant_id: str,
               status: str | None = None) -> list[dict[str, Any]]:
    if status and status not in CASE_STATES:
        raise ValidationError("case status filter is invalid")
    query = (
        "SELECT c.id,c.alert_id,c.title,c.status,c.priority,c.assignee_id,u.username assignee," 
        "c.created_at,c.updated_at,(SELECT COUNT(*) FROM timeline t WHERE t.case_id=c.id) "
        "evidence_count FROM cases c LEFT JOIN users u ON u.id=c.assignee_id WHERE c.tenant_id=?"
    )
    values: tuple[Any, ...] = (tenant_id,)
    if status:
        query += " AND c.status=?"
        values += (status,)
    query += " ORDER BY CASE c.priority WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
    query += "WHEN 'medium' THEN 2 ELSE 3 END,c.updated_at DESC LIMIT 500"
    return [dict(row) for row in connection.execute(query, values)]


def list_tenant_users(connection: sqlite3.Connection, tenant_id: str) -> list[dict[str, Any]]:
    rows = connection.execute(
        "SELECT id,username,role,active,created_at FROM users WHERE tenant_id=? "
        "ORDER BY username", (tenant_id,),
    )
    return [dict(row) for row in rows]


def timeline(connection: sqlite3.Connection, tenant_id: str, case_id: str) -> list[dict[str, Any]]:
    rows = connection.execute(
        "SELECT t.id,t.kind,t.summary,t.evidence_json,t.created_at,u.username actor "
        "FROM timeline t LEFT JOIN users u ON u.id=t.actor_id "
        "WHERE t.tenant_id=? AND t.case_id=? ORDER BY t.created_at,t.id",
        (tenant_id, case_id),
    )
    return [dict(row) | {"evidence": json.loads(row["evidence_json"])} for row in rows]


def _timeline(connection: sqlite3.Connection, principal: Principal, case_id: str,
              kind: str, summary: str, evidence: dict[str, Any]) -> str:
    timeline_id = new_id("tl")
    connection.execute(
        "INSERT INTO timeline(id,tenant_id,case_id,actor_id,kind,summary,evidence_json,created_at) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (timeline_id, principal.tenant_id, case_id, principal.id, kind,
         redact_text(summary, 240), canonical_json(evidence), now_utc()),
    )
    return timeline_id


def _case_row(connection: sqlite3.Connection, tenant_id: str, case_id: str) -> sqlite3.Row | None:
    return connection.execute(
        "SELECT * FROM cases WHERE tenant_id=? AND id=?", (tenant_id, case_id)
    ).fetchone()


def _transition_allowed(current: str, target: str) -> bool:
    allowed = {
        "open": {"investigating", "contained", "resolved"},
        "investigating": {"contained", "resolved"},
        "contained": {"investigating", "resolved"},
        "resolved": {"closed", "investigating"},
        "closed": set(),
    }
    return target == current or target in allowed.get(current, set())
