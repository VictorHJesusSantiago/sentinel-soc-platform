"""Hash-chain creation, migration, verification, and failure behavior for audit rows."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from sentinel_soc.audit import record_audit, recent_audit_validation
from sentinel_soc.audit_chain import (
    AUDIT_GENESIS, audit_entry_hash, migrate_audit_chain, verify_all_audit_chains,
    verify_audit_chain,
)
from sentinel_soc.cli import readiness_report
from sentinel_soc.config import Settings
from sentinel_soc.identity import Principal
from sentinel_soc.service import SentinelService
from sentinel_soc.storage import database, transaction


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class AuditChainTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="sentinel-audit-chain-")
        defaults = Settings.from_environment(PROJECT_ROOT)
        self.settings = replace(defaults, database=Path(self.temporary.name) / "chain.sqlite3")
        self.service = SentinelService(self.settings)
        self.admin = self._principal("admin", "tenant-demo")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _principal(self, username: str, tenant_id: str) -> Principal:
        with database(self.settings.database) as connection:
            row = connection.execute(
                "SELECT id,tenant_id,username,role FROM users WHERE tenant_id=? AND username=?",
                (tenant_id, username),
            ).fetchone()
        if row is None:
            raise AssertionError("expected synthetic user was not seeded")
        return Principal(row["id"], row["tenant_id"], row["username"], row["role"], "csrf-chain")

    def _record(self, principal: Principal, tenant_id: str, request_id: str) -> int:
        with database(self.settings.database) as connection, transaction(connection):
            return record_audit(connection, principal, tenant_id, "case.updated", "case",
                                 "case-synthetic", request_id, {"status": "investigating"})

    def test_entries_link_canonical_hashes_in_tenant_order(self) -> None:
        first_id = self._record(self.admin, "tenant-demo", "chain-entry-0001")
        second_id = self._record(self.admin, "tenant-demo", "chain-entry-0002")
        with database(self.settings.database) as connection:
            rows = connection.execute(
                "SELECT * FROM audit_log WHERE tenant_id=? ORDER BY id", ("tenant-demo",),
            ).fetchall()
            status = verify_audit_chain(connection, "tenant-demo")
        self.assertEqual([row["id"] for row in rows], [first_id, second_id])
        self.assertEqual(rows[0]["previous_hash"], AUDIT_GENESIS)
        self.assertEqual(rows[0]["entry_hash"], audit_entry_hash(dict(rows[0])))
        self.assertEqual(rows[1]["previous_hash"], rows[0]["entry_hash"])
        self.assertTrue(status["valid"])
        self.assertEqual(status["inspected"], 2)

    def test_tenant_chains_start_independently_and_writer_checks_principal(self) -> None:
        blue = self._principal("blue-analyst", "tenant-blue")
        self._record(self.admin, "tenant-demo", "demo-chain-0001")
        self._record(blue, "tenant-blue", "blue-chain-0001")
        with database(self.settings.database) as connection:
            rows = connection.execute(
                "SELECT tenant_id,previous_hash FROM audit_log ORDER BY id"
            ).fetchall()
            with transaction(connection), self.assertRaises(ValueError):
                record_audit(connection, self.admin, "tenant-blue", "case.updated", "case",
                             "case-1", "cross-tenant-0001")
            checks = verify_all_audit_chains(connection)
        self.assertEqual(rows[0]["previous_hash"], AUDIT_GENESIS)
        self.assertEqual(rows[1]["previous_hash"], AUDIT_GENESIS)
        self.assertTrue(checks["valid"])

    def test_editing_details_is_reported_at_the_changed_row(self) -> None:
        entry_id = self._record(self.admin, "tenant-demo", "tamper-row-0001")
        with database(self.settings.database) as connection, transaction(connection):
            connection.execute(
                "UPDATE audit_log SET details_json=? WHERE id=?",
                ('{"status":"closed"}', entry_id),
            )
        with database(self.settings.database) as connection:
            result = verify_audit_chain(connection, "tenant-demo")
            recent = recent_audit_validation(connection, "tenant-demo")
        self.assertFalse(result["valid"])
        self.assertEqual(result["invalid_id"], entry_id)
        self.assertEqual(result["reason"], "entry_hash_mismatch")
        self.assertFalse(recent["valid"])
        self.assertFalse(recent["chain_valid"])

    def test_deleting_an_interior_row_breaks_the_next_link(self) -> None:
        ids = [self._record(self.admin, "tenant-demo", f"delete-gap-{index:04d}")
               for index in range(1, 4)]
        with database(self.settings.database) as connection, transaction(connection):
            connection.execute("DELETE FROM audit_log WHERE id=?", (ids[1],))
        with database(self.settings.database) as connection:
            result = verify_audit_chain(connection, "tenant-demo")
        self.assertFalse(result["valid"])
        self.assertEqual(result["invalid_id"], ids[2])
        self.assertEqual(result["reason"], "chain_link_mismatch")

    def test_writer_requires_transaction_and_refuses_a_corrupt_tip(self) -> None:
        with database(self.settings.database) as connection:
            with self.assertRaises(RuntimeError):
                record_audit(connection, self.admin, "tenant-demo", "case.updated", "case",
                             "case-1", "outside-transaction")
        entry_id = self._record(self.admin, "tenant-demo", "tip-check-0001")
        with database(self.settings.database) as connection, transaction(connection):
            connection.execute(
                "UPDATE audit_log SET details_json=? WHERE id=?",
                ('{"changed":true}', entry_id),
            )
        with database(self.settings.database) as connection, transaction(connection):
            with self.assertRaises(RuntimeError):
                record_audit(connection, self.admin, "tenant-demo", "case.updated", "case",
                             "case-2", "tip-check-0002")

    def test_readiness_fails_when_the_audit_chain_has_been_changed(self) -> None:
        entry_id = self._record(self.admin, "tenant-demo", "readiness-check-0001")
        with database(self.settings.database) as connection, transaction(connection):
            connection.execute("UPDATE audit_log SET action=? WHERE id=?", ("case.closed", entry_id))
        report = readiness_report(self.service)
        self.assertFalse(report["ready"])
        self.assertFalse(report["audit_chain"]["valid"])
        self.assertEqual(report["audit_chain"]["invalid_tenants"], ["tenant-demo"])

    def test_legacy_schema_migration_backfills_each_tenant_separately(self) -> None:
        legacy_path = Path(self.temporary.name) / "legacy.sqlite3"
        raw = sqlite3.connect(legacy_path)
        raw.executescript(
            "CREATE TABLE tenants(id TEXT PRIMARY KEY,name TEXT NOT NULL,created_at TEXT NOT NULL);"
            "INSERT INTO tenants VALUES('tenant-old','Old lab','2026-01-01T00:00:00+00:00');"
            "CREATE TABLE audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "tenant_id TEXT NOT NULL REFERENCES tenants(id),actor_id TEXT,action TEXT NOT NULL,"
            "object_type TEXT NOT NULL,object_id TEXT NOT NULL,request_id TEXT NOT NULL,"
            "details_json TEXT NOT NULL,created_at TEXT NOT NULL);"
            "INSERT INTO audit_log(tenant_id,action,object_type,object_id,request_id,details_json,created_at)"
            " VALUES('tenant-old','case.created','case','case-old','legacy-0001','{}','2026-01-02T00:00:00+00:00');"
            "INSERT INTO audit_log(tenant_id,action,object_type,object_id,request_id,details_json,created_at)"
            " VALUES('tenant-old','case.closed','case','case-old','legacy-0002','{}','2026-01-03T00:00:00+00:00');"
        )
        raw.close()
        legacy_settings = replace(self.settings, database=legacy_path)
        migrated_service = SentinelService(legacy_settings)
        with database(legacy_path) as connection:
            rows = connection.execute(
                "SELECT * FROM audit_log WHERE tenant_id='tenant-old' ORDER BY id"
            ).fetchall()
            result = verify_audit_chain(connection, "tenant-old")
        self.assertTrue(migrated_service.settings.database.exists())
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["previous_hash"], AUDIT_GENESIS)
        self.assertEqual(rows[1]["previous_hash"], rows[0]["entry_hash"])
        self.assertTrue(result["valid"])

    def test_migration_does_not_repair_partial_hash_state_automatically(self) -> None:
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        connection.executescript(
            "CREATE TABLE audit_log(id INTEGER PRIMARY KEY,tenant_id TEXT NOT NULL,"
            "actor_id TEXT,action TEXT NOT NULL,object_type TEXT NOT NULL,object_id TEXT NOT NULL,"
            "request_id TEXT NOT NULL,details_json TEXT NOT NULL,created_at TEXT NOT NULL,"
            "previous_hash TEXT NOT NULL DEFAULT '');"
        )
        connection.execute(
            "INSERT INTO audit_log VALUES(1,'tenant-x',NULL,'case.created','case','case-x',"
            "'partial-0001','{}','2026-01-01T00:00:00+00:00',"
            "'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff')"
        )
        connection.commit()
        with self.assertRaisesRegex(RuntimeError, "partial audit hash-chain state"):
            migrate_audit_chain(connection)
        columns = {row[1] for row in connection.execute("PRAGMA table_info(audit_log)")}
        self.assertNotIn("entry_hash", columns)
        connection.close()


if __name__ == "__main__":
    unittest.main()
