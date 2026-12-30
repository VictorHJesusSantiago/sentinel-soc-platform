"""Security boundaries, organization isolation, redaction, and audit coverage."""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from sentinel_soc import cases, intel, rules
from sentinel_soc.config import Settings
from sentinel_soc.identity import Principal, hash_password, require_role, verify_password
from sentinel_soc.sanitize import redact_object, redact_text, safe_filename
from sentinel_soc.service import SentinelService
from sentinel_soc.storage import database, transaction
from sentinel_soc.validation import ValidationError, bounded_json, event_time, parse_json_bytes


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class SecurityBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="sentinel-security-")
        defaults = Settings.from_environment(PROJECT_ROOT)
        self.settings = replace(defaults, database=Path(self.temporary.name) / "security.sqlite3")
        self.service = SentinelService(self.settings)
        self.admin = self.user("admin", "tenant-demo")
        self.analyst = self.user("analyst", "tenant-demo")
        self.viewer = self.user("viewer", "tenant-demo")
        self.blue = self.user("blue-analyst", "tenant-blue")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def user(self, name: str, tenant: str) -> Principal:
        with database(self.settings.database) as connection:
            row = connection.execute(
                "SELECT id,tenant_id,username,role FROM users WHERE tenant_id=? AND username=?",
                (tenant, name),
            ).fetchone()
        return Principal(row["id"], row["tenant_id"], row["username"], row["role"], "csrf-security-test")

    def test_password_hash_is_salted_and_verifies_without_plaintext_storage(self) -> None:
        first = hash_password("A-long-demo-passphrase-111")
        second = hash_password("A-long-demo-passphrase-111")
        self.assertNotEqual(first, second)
        self.assertTrue(verify_password("A-long-demo-passphrase-111", first))
        self.assertFalse(verify_password("different-password", first))
        self.assertFalse(verify_password("A-long-demo-passphrase-111", "not-a-hash"))
        with database(self.settings.database) as connection:
            stored = connection.execute(
                "SELECT password_hash FROM users WHERE id=?", (self.admin.id,)
            ).fetchone()[0]
        self.assertNotIn("ChangeMe-Admin-8421", stored)
        self.assertTrue(stored.startswith("pbkdf2_sha256$"))

    def test_role_ladder_denies_viewer_mutation_and_limits_rule_edits(self) -> None:
        with self.assertRaises(PermissionError):
            require_role(self.viewer, "analyst")
        require_role(self.analyst, "analyst")
        with database(self.settings.database) as connection:
            with transaction(connection):
                with self.assertRaises(PermissionError):
                    rules.version_rule(connection, "tenant-demo", self.analyst,
                                       "auth-failure-burst", {"enabled": False})
            with transaction(connection):
                changed = rules.version_rule(connection, "tenant-demo", self.admin,
                    "auth-failure-burst", {"window_seconds": 900, "severity": "CRITICAL"})
        self.assertEqual(changed["version"], 2)
        self.assertEqual(changed["window_seconds"], 900)
        with database(self.settings.database) as connection:
            history = connection.execute(
                "SELECT version FROM rules WHERE tenant_id='tenant-demo' AND id='auth-failure-burst' "
                "ORDER BY version"
            ).fetchall()
        self.assertEqual([row[0] for row in history], [1, 2])

    def test_every_event_and_case_lookup_is_scoped_to_the_authenticated_tenant(self) -> None:
        self.service.run_demo(self.analyst, "tenant-isolation-demo")
        with database(self.settings.database) as connection:
            demo_events = connection.execute(
                "SELECT COUNT(*) FROM events WHERE tenant_id=?", ("tenant-demo",)
            ).fetchone()[0]
            blue_events = connection.execute(
                "SELECT COUNT(*) FROM events WHERE tenant_id=?", ("tenant-blue",)
            ).fetchone()[0]
            alert = connection.execute(
                "SELECT id FROM alerts WHERE tenant_id=? LIMIT 1", ("tenant-demo",)
            ).fetchone()[0]
            visible_to_blue = cases.alert_detail(connection, "tenant-blue", alert)
            visible_demo = cases.alert_detail(connection, "tenant-demo", alert)
        self.assertEqual(demo_events, 14)
        self.assertEqual(blue_events, 0)
        self.assertIsNone(visible_to_blue)
        self.assertIsNotNone(visible_demo)

    def test_one_organization_cannot_assign_its_case_to_another(self) -> None:
        with database(self.settings.database) as connection, transaction(connection):
            case = cases.create_case(connection, self.analyst, "Tenant boundary review",
                "Keep identity and evidence within the selected organization.", "medium", "case-boundary")
            with self.assertRaises(ValueError):
                cases.assign_case(connection, self.analyst, case["id"], self.blue.id, "foreign-assignee")

    def test_threat_indicators_are_partitioned_by_tenant(self) -> None:
        payload = {"source": "tenant-a-feed", "indicators": [{
            "indicator_type": "ipv4", "value": "198.51.100.250", "confidence": 80,
            "description": "Synthetic indicator visible only to tenant demo",
        }]}
        with database(self.settings.database) as connection, transaction(connection):
            result = intel.import_json(connection, "tenant-demo", payload)
        self.assertEqual(result["inserted"], 1)
        with database(self.settings.database) as connection:
            demo_rows = intel.all_indicators(connection, "tenant-demo")
            blue_rows = intel.all_indicators(connection, "tenant-blue")
        self.assertEqual(len(demo_rows), 1)
        self.assertEqual(blue_rows, [])

    def test_sensitive_keys_emails_and_bearer_values_are_redacted(self) -> None:
        record = {
            "username": "analyst@example.org",
            "password": "never-store-this",
            "nested": {"access_token": "very-secret-token", "message": "Bearer AAAAAAAAAAAAAAA"},
        }
        redacted = redact_object(record)
        self.assertEqual(redacted["password"], "[REDACTED]")
        self.assertEqual(redacted["nested"]["access_token"], "[REDACTED]")
        self.assertNotIn("analyst@example.org", str(redacted))
        self.assertNotIn("AAAAAAAAAAAAAAA", redact_text("Authorization: Bearer AAAAAAAAAAAAAAA"))
        self.assertNotIn("never-store-this", str(redacted))

    def test_json_guard_rejects_depth_controls_and_non_finite_values(self) -> None:
        nested: object = {"leaf": True}
        for _ in range(12):
            nested = {"child": nested}
        with self.assertRaises(ValidationError):
            bounded_json(nested, max_depth=5)
        with self.assertRaises(ValidationError):
            parse_json_bytes(b'{"measurement":NaN}', 1000)
        with self.assertRaises(ValidationError):
            parse_json_bytes(b'{"measurement":1e999}', 1000)

    def test_timestamp_requires_timezone_and_bounds_future_skew(self) -> None:
        with self.assertRaises(ValidationError):
            event_time("2026-11-12T10:00:00")
        with self.assertRaises(ValidationError):
            event_time("2099-01-01T00:00:00Z")
        self.assertTrue(event_time("2026-12-01T10:00:00-03:00").endswith("+00:00"))

    def test_filename_sanitizer_removes_path_segments_and_controls(self) -> None:
        self.assertEqual(safe_filename("../../triage log.txt"), "triage_log.txt")
        self.assertEqual(safe_filename("\\private\\..\\proof.json"), "proof.json")
        self.assertEqual(safe_filename("..."), "evidence.txt")

    def test_password_policy_rejects_short_values(self) -> None:
        with self.assertRaises(ValueError):
            hash_password("too-short")
        with self.assertRaises(ValueError):
            hash_password("x" * 257)


if __name__ == "__main__":
    unittest.main()
