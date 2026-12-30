"""Application services assembled around one tenant-aware SQLite database."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import cases, dashboard, intel, ingestion, rules
from .audit import record_audit
from .config import Settings
from .identity import Principal, require_role
from .playbooks import execute_simulation
from .storage import database, initialize, tenant_storage_stats, transaction
from .util import new_id, now_utc
from .validation import ValidationError


class SentinelService:
    """Public orchestration boundary used by the API and local simulator."""

    def __init__(self, settings: Settings):
        self.settings = settings
        initialize(settings)
        with database(settings.database) as connection:
            tenants = connection.execute("SELECT id FROM tenants").fetchall()
            for tenant in tenants:
                rules.seed_rules(connection, tenant["id"])

    def open(self) -> sqlite3.Connection:
        return connect(self.settings.database)

    def run_demo(self, principal: Principal, request_id: str) -> dict[str, Any]:
        require_role(principal, "analyst")
        if not self.settings.allow_demo_reset:
            raise ValidationError("the synthetic simulator is disabled by configuration")
        feed_path = self.settings.demo_feed
        if not feed_path.is_file():
            raise ValidationError("the synthetic event feed is missing")
        try:
            text = _replay_fixture(feed_path.read_text(encoding="utf-8"))
            event_count = sum(1 for line in text.splitlines() if line.strip())
            if event_count > self.settings.max_events_per_batch:
                raise ValidationError("the demo feed exceeds the event batch limit")
            with database(self.settings.database) as connection, transaction(connection):
                _ensure_demo_indicators(connection, principal.tenant_id)
                ingestion_result = ingestion.ingest_jsonl(
                    connection, principal, text, request_id,
                    self.settings.max_events_per_batch,
                    self.settings.ingest_events_per_minute,
                )
                alerts = cases.list_alerts(connection, principal.tenant_id, limit=200)
                false_positive_candidates = [
                    {"id": row["id"], "title": row["title"], "summary": row["summary"],
                     "actor_hint": "lab-noise-check"}
                    for row in alerts if "lab-noise-check" in row["summary"]
                ]
                record_audit(
                    connection, principal, principal.tenant_id, "simulator.completed", "simulation",
                    request_id, request_id, {"events": event_count,
                                 "false_positive_candidates": len(false_positive_candidates)},
                )
                return {
                    "mode": "synthetic-only",
                    "events_in_fixture": event_count,
                    "ingestion": ingestion_result,
                    "alerts": alerts,
                    "false_positive_candidates": false_positive_candidates,
                    "next_steps": [
                        "Review a high-severity alert and mark it triaged.",
                        "Open a case, assign an analyst, and add evidence.",
                        "Run a defensive playbook in simulation mode.",
                        "Resolve the case and close its linked alert.",
                    ],
                }
        except OSError as error:
            raise ValidationError("the synthetic event feed could not be read") from error

    def ingest(self, principal: Principal, events: Any, request_id: str) -> dict[str, Any]:
        with database(self.settings.database) as connection, transaction(connection):
            return ingestion.ingest_batch(
                connection, principal, events, request_id,
                self.settings.max_events_per_batch,
                self.settings.ingest_events_per_minute,
            )

    def import_intel(self, principal: Principal, payload: Any, request_id: str) -> dict[str, Any]:
        require_role(principal, "tenant_admin")
        with database(self.settings.database) as connection, transaction(connection):
            importer = intel.import_stix if isinstance(payload, dict) and payload.get("type") == "bundle" \
                else intel.import_json
            result = importer(connection, principal.tenant_id, payload)
            record_audit(connection, principal, principal.tenant_id, "intel.imported", "threat_feed",
                         request_id, request_id, result)
            return result

    def import_intel_csv(self, principal: Principal, text: str, request_id: str) -> dict[str, Any]:
        require_role(principal, "tenant_admin")
        with database(self.settings.database) as connection, transaction(connection):
            result = intel.import_csv(connection, principal.tenant_id, text)
            record_audit(connection, principal, principal.tenant_id, "intel.imported", "threat_feed",
                         request_id, request_id, result)
            return result

    def overview(self, principal: Principal) -> dict[str, Any]:
        with database(self.settings.database) as connection:
            return {
                "metrics": dashboard.dashboard_metrics(connection, principal.tenant_id),
                "alert_aging": dashboard.alert_aging(connection, principal.tenant_id),
                "response_sla": dashboard.response_sla(connection, principal.tenant_id),
                "ingestion_health": dashboard.ingestion_health(connection, principal.tenant_id),
                "storage": tenant_storage_stats(connection, principal.tenant_id),
                "workload": dashboard.workload_by_assignee(connection, principal.tenant_id),
                "detection_quality": dashboard.detection_quality(connection, principal.tenant_id),
                "alerts": cases.list_alerts(connection, principal.tenant_id, limit=30),
                "cases": cases.list_cases(connection, principal.tenant_id)[:30],
            }

    def create_case_from_alert(self, principal: Principal, alert_id: str,
                               request_id: str) -> dict[str, Any]:
        with database(self.settings.database) as connection, transaction(connection):
            alert = cases.alert_detail(connection, principal.tenant_id, alert_id)
            if alert is None:
                raise LookupError("alert was not found")
            priority = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium",
                        "LOW": "low", "INFO": "low"}[alert["severity"]]
            return cases.create_case(
                connection, principal, f"Investigation: {alert['title']}",
                f"Review detection {alert['id']} and validate its linked evidence.",
                priority, request_id, alert_id,
            )

    def run_playbook(self, principal: Principal, case_id: str, playbook_id: str,
                     request_id: str) -> dict[str, Any]:
        with database(self.settings.database) as connection, transaction(connection):
            return execute_simulation(connection, principal, case_id, playbook_id, request_id)


def _ensure_demo_indicators(connection: sqlite3.Connection, tenant_id: str) -> None:
    indicators = {"indicators": [
        {"indicator_type": "ipv4", "value": "203.0.113.77", "confidence": 88,
         "description": "Synthetic documentation range used by the lab fixture"},
        {"indicator_type": "domain", "value": "updates-lab.invalid", "confidence": 74,
         "description": "Reserved invalid domain used by synthetic telemetry"},
    ], "source": "sentinel-local-demo"}
    intel.import_json(connection, tenant_id, indicators)


def _replay_fixture(text: str) -> str:
    """Replay fixture records with fresh, ordered timestamps for temporal rules."""
    lines = [line for line in text.splitlines() if line.strip()]
    start = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=5)
    replayed = []
    for index, line in enumerate(lines):
        record = json.loads(line)
        record["occurred_at"] = (start + timedelta(seconds=index * 10)).isoformat(timespec="seconds")
        replayed.append(json.dumps(record, ensure_ascii=False, separators=(",", ":")))
    return "\n".join(replayed)
