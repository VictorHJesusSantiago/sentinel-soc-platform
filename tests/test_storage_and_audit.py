"""SQLite readiness, bounded retention, tenant statistics, and audit export behavior."""

from __future__ import annotations

import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from sentinel_soc.audit import action_counts, export_jsonl, list_audit, recent_audit_validation, record_audit
from sentinel_soc.config import Settings
from sentinel_soc.identity import Principal
from sentinel_soc.sanitize import redact_csv
from sentinel_soc.service import SentinelService
from sentinel_soc.storage import (
    database, prune_expired_sessions, schema_health, tenant_storage_stats, transaction,
)
from sentinel_soc.util import bounded_integer, bounded_limit, chunks, merge_counts, page_window, parse_utc
from sentinel_soc.validation import ValidationError


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class StorageAndAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="sentinel-storage-")
        defaults = Settings.from_environment(PROJECT_ROOT)
        self.settings = replace(defaults, database=Path(self.temporary.name) / "storage.sqlite3")
        self.service = SentinelService(self.settings)
        with database(self.settings.database) as connection:
            row = connection.execute(
                "SELECT id,tenant_id,username,role FROM users WHERE username='admin'"
            ).fetchone()
        self.admin = Principal(row["id"], row["tenant_id"], row["username"], row["role"], "csrf-storage")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_schema_health_and_tenant_storage_counts_are_consistent(self) -> None:
        with database(self.settings.database) as connection:
            health = schema_health(connection)
            demo = tenant_storage_stats(connection, "tenant-demo")
            blue = tenant_storage_stats(connection, "tenant-blue")
        self.assertTrue(health["healthy"])
        self.assertEqual(health["foreign_key_violations"], 0)
        self.assertGreaterEqual(health["tables_found"], 15)
        self.assertEqual(demo["sources"], 1)
        self.assertEqual(demo["events"], 0)
        self.assertEqual(blue["sources"], 1)
        self.assertEqual(blue["audit_entries"], 0)

    def test_expired_session_cleanup_is_bounded_and_keeps_live_session(self) -> None:
        with database(self.settings.database) as connection, transaction(connection):
            for index in range(3):
                connection.execute(
                    "INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at,created_at) "
                    "VALUES(?,?,?,?,?)",
                    (f"expired-hash-{index}", self.admin.id, f"csrf-{index}",
                     "2000-01-01T00:00:00+00:00", "2000-01-01T00:00:00+00:00"),
                )
            connection.execute(
                "INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at,created_at) "
                "VALUES(?,?,?,?,?)",
                ("live-session-hash", self.admin.id, "csrf-live",
                 "2099-01-01T00:00:00+00:00", "2026-12-11T00:00:00+00:00"),
            )
            deleted = prune_expired_sessions(connection, maximum=2)
            remaining_expired = connection.execute(
                "SELECT COUNT(*) FROM sessions WHERE expires_at<'2026-01-01T00:00:00+00:00'"
            ).fetchone()[0]
            live = connection.execute(
                "SELECT COUNT(*) FROM sessions WHERE token_hash='live-session-hash'"
            ).fetchone()[0]
        self.assertEqual(deleted, 2)
        self.assertEqual(remaining_expired, 1)
        self.assertEqual(live, 1)

    def test_session_cleanup_rejects_unbounded_batch_sizes(self) -> None:
        with database(self.settings.database) as connection:
            with self.assertRaises(ValueError):
                prune_expired_sessions(connection, maximum=0)
            with self.assertRaises(ValueError):
                prune_expired_sessions(connection, maximum=100_001)
            with self.assertRaises(ValueError):
                prune_expired_sessions(connection, maximum=True)

    def test_audit_export_is_chronological_tenant_scoped_and_redacted(self) -> None:
        with database(self.settings.database) as connection, transaction(connection):
            record_audit(connection, self.admin, "tenant-demo", "case.note", "case", "case-1",
                         "audit-export-0001", {"password": "unsafe-secret",
                                               "contact": "analyst@example.org"})
            record_audit(connection, self.admin, "tenant-demo", "case.closed", "case", "case-1",
                         "audit-export-0002", {"status": "closed"})
        with database(self.settings.database) as connection:
            exported = export_jsonl(connection, "tenant-demo", 10).splitlines()
            blue_export = export_jsonl(connection, "tenant-blue", 10)
            rows = list_audit(connection, "tenant-demo", 10)
            check = recent_audit_validation(connection, "tenant-demo")
            counts = action_counts(connection, "tenant-demo")
        self.assertEqual(len(exported), 2)
        self.assertIn("case.note", exported[0])
        self.assertNotIn("unsafe-secret", "\n".join(exported))
        self.assertNotIn("analyst@example.org", "\n".join(exported))
        self.assertEqual(blue_export, "")
        self.assertEqual(rows[0]["action"], "case.closed")
        self.assertTrue(check["valid"])
        self.assertEqual(check["inspected"], 2)
        self.assertEqual(counts[0]["count"], 1)

    def test_audit_validation_detects_malformed_detail_shapes(self) -> None:
        malformed = {"id": 1, "tenant_id": "tenant-demo", "actor_id": self.admin.id,
                     "action": "case.update", "object_type": "case", "object_id": "c1",
                     "request_id": "audit-check-0001", "details_json": "[]",
                     "created_at": "2026-12-11T12:00:00+00:00"}
        from sentinel_soc.audit import verify_audit_shape
        self.assertFalse(verify_audit_shape(malformed))
        malformed["details_json"] = "not-json"
        self.assertFalse(verify_audit_shape(malformed))

    def test_csv_evidence_redacts_secret_columns_and_neutralizes_formulas(self) -> None:
        evidence = "user,password,note\nanalyst@example.org,unsafe-secret,=IMPORTDATA('https://bad.invalid')\n"
        cleaned = redact_csv(evidence)
        self.assertIn("[REDACTED]", cleaned)
        self.assertIn("[REDACTED_EMAIL]", cleaned)
        self.assertIn("'=IMPORTDATA", cleaned)
        self.assertNotIn("unsafe-secret", cleaned)
        with self.assertRaises(ValueError):
            redact_csv('name,value\n"unterminated,cell')

    def test_utility_limits_reject_boolean_and_unbounded_inputs(self) -> None:
        self.assertEqual(bounded_integer("25", "count", 1, 30), 25)
        self.assertEqual(bounded_limit(None, 50, 1, 100), 50)
        with self.assertRaises(ValueError):
            bounded_integer(True, "count", 0, 10)
        with self.assertRaises(ValueError):
            bounded_limit(5000, 10, 1, 100)
        self.assertEqual(page_window(3, 20), (20, 40))
        self.assertEqual(list(chunks([1, 2, 3, 4, 5], 2)), [[1, 2], [3, 4], [5]])

    def test_utility_count_merge_and_timestamp_helpers_are_deterministic(self) -> None:
        self.assertEqual(merge_counts({"ok": 2}, {"ok": 3, "skipped": 1}),
                         {"ok": 5, "skipped": 1})
        with self.assertRaises(ValueError):
            merge_counts({}, {"bad": -1})
        utc = parse_utc("2026-12-11T10:00:00-03:00")
        self.assertEqual(utc.isoformat(), "2026-12-11T13:00:00+00:00")

    def test_configuration_rejects_remote_binding_without_secure_proxy_controls(self) -> None:
        with patch.dict(os.environ, {"SENTINEL_HOST": "0.0.0.0"}, clear=True):
            with self.assertRaises(ValueError):
                Settings.from_environment(PROJECT_ROOT)
        env = {
            "SENTINEL_HOST": "0.0.0.0",
            "SENTINEL_ALLOW_REMOTE": "1",
            "SENTINEL_COOKIE_SECURE": "1",
            "SENTINEL_TRUSTED_HOSTS": "soc.example,127.0.0.1",
        }
        with patch.dict(os.environ, env, clear=True):
            remote = Settings.from_environment(PROJECT_ROOT)
        self.assertTrue(remote.allow_remote)
        self.assertTrue(remote.cookie_secure)
        self.assertEqual(remote.trusted_hosts, ("soc.example", "127.0.0.1"))
        self.assertGreaterEqual(remote.runtime_limits()["events_per_batch"], 1)


if __name__ == "__main__":
    unittest.main()
