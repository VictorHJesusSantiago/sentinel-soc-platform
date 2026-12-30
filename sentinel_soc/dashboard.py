"""Tenant-scoped operational metrics and short-window SOC dashboards."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any


def dashboard_metrics(connection: sqlite3.Connection, tenant_id: str) -> dict[str, Any]:
    counts = connection.execute(
        "SELECT (SELECT COUNT(*) FROM events WHERE tenant_id=?) events_total," 
        "(SELECT COUNT(*) FROM alerts WHERE tenant_id=? AND status IN ('new','triaged')) alerts_open," 
        "(SELECT COUNT(*) FROM cases WHERE tenant_id=? AND status NOT IN ('resolved','closed')) cases_open," 
        "(SELECT COUNT(*) FROM threat_indicators WHERE tenant_id=?) indicators_total," 
        "(SELECT COUNT(*) FROM cases WHERE tenant_id=? AND assignee_id IS NULL) cases_unassigned",
        (tenant_id, tenant_id, tenant_id, tenant_id, tenant_id),
    ).fetchone()
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="seconds")
    hourly = connection.execute(
        "SELECT substr(occurred_at,1,13) hour,COUNT(*) events "
        "FROM events WHERE tenant_id=? AND occurred_at>=? GROUP BY hour ORDER BY hour",
        (tenant_id, since),
    )
    severity = connection.execute(
        "SELECT severity,COUNT(*) count FROM alerts WHERE tenant_id=? "
        "AND status IN ('new','triaged') GROUP BY severity ORDER BY "
        "CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 "
        "WHEN 'LOW' THEN 3 ELSE 4 END", (tenant_id,),
    )
    case_state = connection.execute(
        "SELECT status,COUNT(*) count FROM cases WHERE tenant_id=? GROUP BY status ORDER BY status",
        (tenant_id,),
    )
    top_actor = connection.execute(
        "SELECT actor,COUNT(*) event_count FROM events WHERE tenant_id=? AND actor IS NOT NULL "
        "AND occurred_at>=? GROUP BY actor ORDER BY event_count DESC,actor LIMIT 8",
        (tenant_id, since),
    )
    sources = connection.execute(
        "SELECT s.id,s.name,s.kind,s.enabled,COUNT(e.id) event_count,MAX(e.occurred_at) last_event "
        "FROM sources s LEFT JOIN events e ON e.source_id=s.id AND e.tenant_id=s.tenant_id "
        "WHERE s.tenant_id=? GROUP BY s.id ORDER BY event_count DESC,s.name", (tenant_id,),
    )
    return {
        "counts": dict(counts),
        "alerts_by_severity": [dict(row) for row in severity],
        "cases_by_status": [dict(row) for row in case_state],
        "events_by_hour": [dict(row) for row in hourly],
        "top_actors_24h": [dict(row) for row in top_actor],
        "sources": [dict(row) for row in sources],
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def alert_aging(connection: sqlite3.Connection, tenant_id: str) -> list[dict[str, Any]]:
    rows = connection.execute(
        "SELECT id,title,severity,status,first_seen,updated_at "
        "FROM alerts WHERE tenant_id=? AND status IN ('new','triaged') "
        "ORDER BY first_seen LIMIT 100", (tenant_id,),
    )
    now = datetime.now(timezone.utc)
    result = []
    for row in rows:
        item = dict(row)
        first_seen = datetime.fromisoformat(item["first_seen"])
        item["age_minutes"] = max(0, int((now - first_seen).total_seconds() // 60))
        result.append(item)
    return result


def workload_by_assignee(connection: sqlite3.Connection, tenant_id: str) -> list[dict[str, Any]]:
    rows = connection.execute(
        "SELECT u.id,u.username,u.role,COUNT(c.id) open_cases FROM users u "
        "LEFT JOIN cases c ON c.assignee_id=u.id AND c.tenant_id=u.tenant_id "
        "AND c.status NOT IN ('resolved','closed') WHERE u.tenant_id=? AND u.active=1 "
        "GROUP BY u.id ORDER BY open_cases DESC,u.username", (tenant_id,),
    )
    return [dict(row) for row in rows]


def detection_quality(connection: sqlite3.Connection, tenant_id: str) -> dict[str, Any]:
    totals = connection.execute(
        "SELECT COUNT(*) total,SUM(CASE WHEN status='false_positive' THEN 1 ELSE 0 END) "
        "false_positives,SUM(CASE WHEN status='closed' THEN 1 ELSE 0 END) closed "
        "FROM alerts WHERE tenant_id=?", (tenant_id,),
    ).fetchone()
    total = totals["total"] or 0
    false_positive = totals["false_positives"] or 0
    return {
        "alerts_total": total,
        "false_positives": false_positive,
        "closed": totals["closed"] or 0,
        "false_positive_rate": round(false_positive / total, 4) if total else 0.0,
        "note": "The rate describes analyst labels on this local synthetic dataset.",
    }


def ingestion_health(connection: sqlite3.Connection, tenant_id: str) -> dict[str, Any]:
    """Summarize active connector freshness without revealing another tenant's state."""
    rows = connection.execute(
        "SELECT s.id,s.name,s.kind,s.enabled,MAX(e.occurred_at) last_event," 
        "COUNT(CASE WHEN e.occurred_at>=? THEN 1 END) recent_events "
        "FROM sources s LEFT JOIN events e ON e.source_id=s.id AND e.tenant_id=s.tenant_id "
        "WHERE s.tenant_id=? GROUP BY s.id ORDER BY s.name",
        ((datetime.now(timezone.utc) - timedelta(minutes=15)).isoformat(timespec="seconds"), tenant_id),
    )
    sources = []
    for row in rows:
        item = dict(row)
        if not item["enabled"]:
            item["health"] = "disabled"
        elif item["last_event"] is None:
            item["health"] = "waiting"
        elif item["recent_events"]:
            item["health"] = "healthy"
        else:
            item["health"] = "quiet"
        sources.append(item)
    return {"enabled": sum(bool(item["enabled"]) for item in sources),
            "healthy": sum(item["health"] == "healthy" for item in sources),
            "waiting": sum(item["health"] == "waiting" for item in sources),
            "sources": sources,
            "window_minutes": 15}


def response_sla(connection: sqlite3.Connection, tenant_id: str) -> dict[str, Any]:
    """Measure open-alert age against explicit synthetic triage targets."""
    targets = {"CRITICAL": 15, "HIGH": 60, "MEDIUM": 240, "LOW": 1440, "INFO": 1440}
    rows = connection.execute(
        "SELECT id,title,severity,status,first_seen FROM alerts WHERE tenant_id=? "
        "AND status IN ('new','triaged') ORDER BY first_seen", (tenant_id,),
    )
    now = datetime.now(timezone.utc)
    results = []
    for row in rows:
        entry = dict(row)
        first = datetime.fromisoformat(entry["first_seen"])
        age = max(0, int((now - first).total_seconds() // 60))
        target = targets[entry["severity"]]
        entry["age_minutes"] = age
        entry["target_minutes"] = target
        entry["breached"] = age > target
        results.append(entry)
    return {"open_alerts": len(results),
            "breached": sum(bool(item["breached"]) for item in results),
            "targets_minutes": targets,
            "alerts": results}
