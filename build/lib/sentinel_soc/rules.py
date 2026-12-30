"""Versioned detection rules with temporal correlation over tenant events."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from .identity import Principal, require_role
from .util import canonical_json, new_id, now_utc
from .validation import ValidationError, clean_text, identifier, severity


DEFAULT_RULES = (
    ("auth-failure-burst", "Repeated authentication failures", "Five or more failed sign-ins by one identity within ten minutes.", "failure_burst", "HIGH", 600),
    ("success-after-failures", "Successful sign-in after failures", "A successful sign-in follows repeated failures for the same identity.", "success_after_failures", "HIGH", 600),
    ("privilege-change", "Privileged role change", "An event reports a newly granted privileged role.", "privilege_change", "CRITICAL", 900),
    ("threat-indicator-match", "Threat indicator matched", "An observed address, hash, or domain matched imported intelligence.", "indicator_match", "HIGH", 3600),
    ("rapid-country-change", "Rapid country change", "Successful sign-ins for one identity came from different countries within one hour.", "country_change", "MEDIUM", 3600),
)


@dataclass(frozen=True, slots=True)
class Detection:
    rule_id: str
    version: int
    title: str
    severity: str
    summary: str
    dedup_key: str
    event_ids: tuple[str, ...]


def seed_rules(connection: sqlite3.Connection, tenant_id: str, actor_id: str | None = None) -> None:
    now = now_utc()
    for rule_id, name, description, matcher, level, window in DEFAULT_RULES:
        exists = connection.execute(
            "SELECT 1 FROM rules WHERE tenant_id=? AND id=? AND version=1", (tenant_id, rule_id)
        ).fetchone()
        if exists is None:
            connection.execute(
                "INSERT INTO rules(id,tenant_id,version,name,description,matcher,severity," 
                "window_seconds,enabled,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,1,?,?)",
                (rule_id, tenant_id, 1, name, description, matcher, level, window, actor_id, now),
            )


def list_rules(connection: sqlite3.Connection, tenant_id: str) -> list[dict[str, Any]]:
    rows = connection.execute(
        "SELECT r.* FROM rules r JOIN (SELECT id,MAX(version) version FROM rules "
        "WHERE tenant_id=? GROUP BY id) latest ON latest.id=r.id AND latest.version=r.version "
        "WHERE r.tenant_id=? ORDER BY r.name",
        (tenant_id, tenant_id),
    )
    return [dict(row) for row in rows]


def version_rule(connection: sqlite3.Connection, tenant_id: str, actor: Principal,
                 rule_id: str, update: dict[str, Any]) -> dict[str, Any]:
    require_role(actor, "tenant_admin")
    safe_id = identifier(rule_id, "rule_id")
    latest = connection.execute(
        "SELECT * FROM rules WHERE tenant_id=? AND id=? ORDER BY version DESC LIMIT 1",
        (tenant_id, safe_id),
    ).fetchone()
    if latest is None:
        raise ValidationError("rule was not found")
    allowed = {"name", "description", "severity", "window_seconds", "enabled"}
    if not update or set(update) - allowed:
        raise ValidationError("rule update contains unsupported fields")
    name = clean_text(update.get("name", latest["name"]), "name", 120, 3)
    description = clean_text(update.get("description", latest["description"]), "description", 500, 8)
    level = severity(update.get("severity", latest["severity"]))
    window = update.get("window_seconds", latest["window_seconds"])
    if isinstance(window, bool) or not isinstance(window, int) or not 30 <= window <= 86_400:
        raise ValidationError("window_seconds must be between 30 and 86400")
    enabled = update.get("enabled", bool(latest["enabled"]))
    if not isinstance(enabled, bool):
        raise ValidationError("enabled must be a boolean")
    version = latest["version"] + 1
    connection.execute(
        "INSERT INTO rules(id,tenant_id,version,name,description,matcher,severity,window_seconds," 
        "enabled,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (safe_id, tenant_id, version, name, description, latest["matcher"], level, window,
         int(enabled), actor.id, now_utc()),
    )
    return {"id": safe_id, "version": version, "name": name, "severity": level,
            "window_seconds": window, "enabled": enabled}


def evaluate(connection: sqlite3.Connection, tenant_id: str, event_id: str,
              event: dict[str, Any], matches: list[dict[str, Any]]) -> list[Detection]:
    seed_rules(connection, tenant_id)
    rules = list_rules(connection, tenant_id)
    detections: list[Detection] = []
    actor = event.get("actor") or "unknown-actor"
    for rule in rules:
        if not rule["enabled"]:
            continue
        matcher = rule["matcher"]
        event_ids: tuple[str, ...] = (event_id,)
        matched = False
        summary = rule["description"]
        if matcher == "failure_burst" and event.get("event_type") == "auth_failure":
            recent = _recent_events(connection, tenant_id, actor, rule["window_seconds"], "auth_failure")
            matched = len(recent) >= 5
            event_ids = tuple(row["id"] for row in recent[-20:])
            summary = f"{len(recent)} failed sign-ins were correlated for {actor}."
        elif matcher == "success_after_failures" and event.get("event_type") == "auth_success":
            failures = _recent_events(connection, tenant_id, actor, rule["window_seconds"], "auth_failure")
            matched = len(failures) >= 3
            event_ids = tuple(row["id"] for row in failures[-10:]) + (event_id,)
            summary = f"A successful sign-in followed {len(failures)} failures for {actor}."
        elif matcher == "privilege_change":
            matched = event.get("event_type") in {"privilege_granted", "admin_role_granted"}
            summary = f"Privileged access change recorded for {actor}."
        elif matcher == "indicator_match":
            matched = bool(matches)
            names = ", ".join(f"{item['indicator_type']}:{item['value']}" for item in matches[:4])
            summary = f"Event matched imported indicators: {names}." if matched else summary
        elif matcher == "country_change" and event.get("event_type") == "auth_success":
            country = event.get("country")
            if country:
                prior = _recent_events(connection, tenant_id, actor, rule["window_seconds"], "auth_success")
                countries = {row["country"] for row in prior if row["country"]}
                matched = bool(countries - {country})
                event_ids = tuple(row["id"] for row in prior[-10:]) + (event_id,)
                summary = f"Successful sign-ins from multiple countries were correlated for {actor}."
        if matched:
            bucket = _time_bucket(event["occurred_at"], rule["window_seconds"])
            dedup = f"{rule['id']}:{actor.casefold()}:{bucket}"
            detections.append(Detection(rule["id"], rule["version"], rule["name"], rule["severity"],
                                        summary, dedup, tuple(dict.fromkeys(event_ids))))
    return detections


def save_detection(connection: sqlite3.Connection, tenant_id: str, detection: Detection) -> str:
    now = now_utc()
    row = connection.execute(
        "SELECT id FROM alerts WHERE tenant_id=? AND dedup_key=?",
        (tenant_id, detection.dedup_key),
    ).fetchone()
    if row:
        alert_id = row["id"]
        connection.execute(
            "UPDATE alerts SET last_seen=?,updated_at=?,summary=? WHERE id=? AND tenant_id=?",
            (now, now, detection.summary, alert_id, tenant_id),
        )
    else:
        alert_id = new_id("alr")
        connection.execute(
            "INSERT INTO alerts(id,tenant_id,rule_id,rule_version,dedup_key,title,severity,status," 
            "summary,first_seen,last_seen,created_at,updated_at) VALUES(?,?,?,?,?,?,?,'new',?,?,?,?,?)",
            (alert_id, tenant_id, detection.rule_id, detection.version, detection.dedup_key,
             detection.title, detection.severity, detection.summary, now, now, now, now),
        )
    for event_id in detection.event_ids:
        connection.execute(
            "INSERT OR IGNORE INTO alert_events(tenant_id,alert_id,event_id,linked_at) VALUES(?,?,?,?)",
            (tenant_id, alert_id, event_id, now),
        )
    return alert_id


def _recent_events(connection: sqlite3.Connection, tenant_id: str, actor: str,
                   window_seconds: int, event_type: str) -> list[sqlite3.Row]:
    since = (datetime.now(timezone.utc) - timedelta(seconds=window_seconds)).isoformat(timespec="seconds")
    return list(connection.execute(
        "SELECT id,occurred_at,event_type,country FROM events WHERE tenant_id=? AND actor=? "
        "AND event_type=? AND occurred_at>=? ORDER BY occurred_at",
        (tenant_id, actor, event_type, since),
    ))


def _time_bucket(timestamp: str, window_seconds: int) -> int:
    parsed = datetime.fromisoformat(timestamp)
    return int(parsed.timestamp()) // window_seconds
