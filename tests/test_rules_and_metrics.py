"""Versioned detections, threat-feed imports, and operating dashboard metrics."""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from sentinel_soc import dashboard, intel, rules
from sentinel_soc.config import Settings
from sentinel_soc.identity import Principal
from sentinel_soc.service import SentinelService
from sentinel_soc.storage import database, transaction
from sentinel_soc.validation import ValidationError


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class RuleAndMetricTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="sentinel-rules-")
        defaults = Settings.from_environment(PROJECT_ROOT)
        self.settings = replace(defaults, database=Path(self.temporary.name) / "rules.sqlite3")
        self.service = SentinelService(self.settings)
        with database(self.settings.database) as connection:
            row = connection.execute(
                "SELECT id,tenant_id,username,role FROM users WHERE username='admin'"
            ).fetchone()
        self.admin = Principal(row["id"], row["tenant_id"], row["username"], row["role"], "csrf-rule-test")
        with database(self.settings.database) as connection:
            row = connection.execute(
                "SELECT id,tenant_id,username,role FROM users WHERE username='analyst'"
            ).fetchone()
        self.analyst = Principal(row["id"], row["tenant_id"], row["username"], row["role"], "csrf-rule-analyst")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_rule_registry_has_versioned_defensive_rules(self) -> None:
        with database(self.settings.database) as connection:
            rows = rules.list_rules(connection, "tenant-demo")
        self.assertEqual(len(rows), 5)
        self.assertTrue(all(row["version"] == 1 for row in rows))
        matchers = {row["matcher"] for row in rows}
        self.assertEqual(matchers, {
            "failure_burst", "success_after_failures", "privilege_change",
            "indicator_match", "country_change",
        })

    def test_rule_version_can_change_severity_window_and_enabled_state(self) -> None:
        with database(self.settings.database) as connection, transaction(connection):
            version = rules.version_rule(connection, "tenant-demo", self.admin,
                "rapid-country-change", {"severity": "HIGH", "window_seconds": 7200,
                                          "enabled": False})
        self.assertEqual(version["version"], 2)
        self.assertEqual(version["severity"], "HIGH")
        self.assertEqual(version["window_seconds"], 7200)
        self.assertFalse(version["enabled"])

    def test_rule_version_rejects_unknown_or_unsafe_fields(self) -> None:
        with database(self.settings.database) as connection, transaction(connection):
            with self.assertRaises(ValidationError):
                rules.version_rule(connection, "tenant-demo", self.admin,
                                   "rapid-country-change", {"matcher": "shell"})
            with self.assertRaises(ValidationError):
                rules.version_rule(connection, "tenant-demo", self.admin,
                                   "rapid-country-change", {"window_seconds": 0})
            with self.assertRaises(ValidationError):
                rules.version_rule(connection, "tenant-demo", self.admin,
                                   "missing-rule", {"enabled": True})

    def test_synthetic_detection_replay_updates_queue_and_quality_metrics(self) -> None:
        report = self.service.run_demo(self.analyst, "metrics-demo-run")
        candidate = report["false_positive_candidates"][0]
        with database(self.settings.database) as connection, transaction(connection):
            from sentinel_soc.cases import triage_alert
            triage_alert(connection, self.analyst, candidate["id"],
                         "false_positive", "metric-label-request")
        with database(self.settings.database) as connection:
            metric = dashboard.dashboard_metrics(connection, "tenant-demo")
            quality = dashboard.detection_quality(connection, "tenant-demo")
            aging = dashboard.alert_aging(connection, "tenant-demo")
            workload = dashboard.workload_by_assignee(connection, "tenant-demo")
        self.assertEqual(metric["counts"]["events_total"], 14)
        self.assertGreaterEqual(metric["counts"]["alerts_open"], 4)
        self.assertEqual(quality["false_positives"], 1)
        self.assertGreaterEqual(quality["false_positive_rate"], 0.0)
        self.assertTrue(all(item["age_minutes"] >= 0 for item in aging))
        self.assertEqual(len(workload), 4)

    def test_csv_intelligence_import_is_bounded_and_deduplicated(self) -> None:
        feed = "indicator_type,value,confidence,description\nipv4,203.0.113.44,77,Reserved sample address\n"
        with database(self.settings.database) as connection, transaction(connection):
            first = intel.import_csv(connection, "tenant-demo", feed)
            second = intel.import_csv(connection, "tenant-demo", feed)
        self.assertEqual(first["inserted"], 1)
        self.assertEqual(second["duplicates"], 1)
        with database(self.settings.database) as connection:
            items = intel.all_indicators(connection, "tenant-demo")
        self.assertEqual(items[0]["value"], "203.0.113.44")
        self.assertEqual(items[0]["confidence"], 77)

    def test_csv_errors_and_invalid_indicator_types_are_rejected(self) -> None:
        with database(self.settings.database) as connection, transaction(connection):
            with self.assertRaises(ValidationError):
                intel.import_csv(connection, "tenant-demo", "value,confidence\n1.2.3.4,30\n")
            with self.assertRaises(ValidationError):
                intel.import_json(connection, "tenant-demo", {"indicators": [{
                    "indicator_type": "ipv4", "value": "2001:db8::1", "confidence": 80,
                }]})
            with self.assertRaises(ValidationError):
                intel.import_json(connection, "tenant-demo", {"indicators": [{
                    "indicator_type": "domain", "value": "http://bad.example", "confidence": 80,
                }]})

    def test_detection_windows_are_limited_to_the_configured_rule(self) -> None:
        with database(self.settings.database) as connection:
            rule = next(item for item in rules.list_rules(connection, "tenant-demo")
                        if item["matcher"] == "failure_burst")
        self.assertEqual(rule["window_seconds"], 600)
        self.assertEqual(rule["severity"], "HIGH")
        self.assertEqual(rule["enabled"], 1)


if __name__ == "__main__":
    unittest.main()
