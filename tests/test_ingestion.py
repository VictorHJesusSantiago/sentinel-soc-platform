"""Input normalization, connector adapters, deduplication, and rate limits."""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from sentinel_soc import connectors, ingestion
from sentinel_soc.config import Settings
from sentinel_soc.identity import Principal
from sentinel_soc.parsers import parse_connector_record, parse_json_lines, parse_syslog
from sentinel_soc.service import SentinelService
from sentinel_soc.storage import database, transaction
from sentinel_soc.util import now_utc
from sentinel_soc.validation import ValidationError


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class IngestionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="sentinel-ingestion-")
        defaults = Settings.from_environment(PROJECT_ROOT)
        self.settings = replace(defaults, database=Path(self.temporary.name) / "ingestion.sqlite3")
        self.service = SentinelService(self.settings)
        self.analyst = self.user("analyst", "tenant-demo")
        self.admin = self.user("admin", "tenant-demo")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def user(self, username: str, tenant_id: str) -> Principal:
        with database(self.settings.database) as connection:
            row = connection.execute(
                "SELECT id,tenant_id,username,role FROM users WHERE tenant_id=? AND username=?",
                (tenant_id, username),
            ).fetchone()
        return Principal(row["id"], row["tenant_id"], row["username"], row["role"], "csrf-ingest-test")

    def record(self, suffix: str, **overrides: object) -> dict[str, object]:
        result: dict[str, object] = {
            "source_id": "source-synthetic",
            "occurred_at": now_utc(),
            "event_type": "service_health",
            "severity": "INFO",
            "actor": "pipeline-worker",
            "source_ip": "192.0.2.10",
            "destination_ip": "10.10.0.5",
            "outcome": "success",
            "country": "BR",
            "attributes": {"check": suffix, "password": "synthetic-sensitive-value"},
        }
        result.update(overrides)
        return result

    def test_valid_event_normalizes_addresses_and_redacts_secrets(self) -> None:
        parsed = parse_connector_record(self.record("one"), "source-synthetic")
        self.assertEqual(parsed.event_type, "service_health")
        self.assertEqual(parsed.source_ip, "192.0.2.10")
        self.assertEqual(parsed.country, "BR")
        self.assertEqual(parsed.normalized["attributes"]["password"], "[REDACTED]")
        self.assertNotIn("synthetic-sensitive-value", str(parsed.raw))
        self.assertEqual(len(parsed.fingerprint), 64)

    def test_duplicate_ingest_is_idempotent_for_the_same_record(self) -> None:
        event = self.record("dedup-id")
        first = self.service.ingest(self.analyst, [event], "first-ingest-request")
        second = self.service.ingest(self.analyst, [event], "second-ingest-request")
        self.assertEqual(first["accepted"], 1)
        self.assertEqual(second["accepted"], 0)
        self.assertEqual(second["duplicates"], 1)
        with database(self.settings.database) as connection:
            self.assertEqual(connection.execute(
                "SELECT COUNT(*) FROM events WHERE tenant_id='tenant-demo'"
            ).fetchone()[0], 1)

    def test_invalid_records_are_reported_without_losing_valid_neighbors(self) -> None:
        valid = self.record("valid-neighbor")
        invalid = self.record("bad-ip", source_ip="203.0.113.888")
        result = self.service.ingest(self.analyst, [valid, invalid], "partial-batch-request")
        self.assertEqual(result["accepted"], 1)
        self.assertEqual(result["duplicates"], 0)
        self.assertEqual(result["rejected"][0]["index"], 1)
        self.assertIn("source_ip", result["rejected"][0]["error"])

    def test_batches_and_role_limits_fail_before_writing(self) -> None:
        viewer = self.user("viewer", "tenant-demo")
        with self.assertRaises(PermissionError):
            self.service.ingest(viewer, [self.record("unauthorized")], "viewer-ingest-request")
        with self.assertRaises(ValueError):
            self.service.ingest(self.analyst, [], "empty-ingest-request")
        with self.assertRaises(ValueError):
            too_many = [self.record(f"too-many-{index}") for index in range(251)]
            self.service.ingest(self.analyst, too_many, "too-many-request")

    def test_rfc3164_like_syslog_normalizes_failed_sign_in(self) -> None:
        line = "<34>Nov 10 12:42:01 auth-gateway sshd: Failed password for marinsilva from 198.51.100.19 port 42000"
        parsed = parse_syslog(line, "source-synthetic")
        normalized = parse_connector_record(line, "source-synthetic")
        self.assertEqual(parsed["event_type"], "auth_failure")
        self.assertEqual(parsed["outcome"], "failure")
        self.assertEqual(normalized.actor, "marinsilva")
        self.assertEqual(normalized.source_ip, "198.51.100.19")
        self.assertTrue(normalized.occurred_at.endswith("+00:00"))

    def test_syslog_rejects_unbounded_and_malformed_records(self) -> None:
        with self.assertRaises(ValidationError):
            parse_syslog("not syslog")
        with self.assertRaises(ValidationError):
            parse_syslog("<34>Nov 10 12:42:01 host sshd: " + "x" * 6000)
        with self.assertRaises(ValidationError):
            parse_json_lines("{broken}", "source-synthetic", 10)

    def test_json_connectors_reject_invalid_unicode_before_size_measurement(self) -> None:
        malformed = self.record("malformed-unicode", actor="analyst" + chr(0xD800))
        with self.assertRaises(ValidationError):
            connectors.connector_record_batch("json", [malformed], 10)
        with self.assertRaises(ValidationError):
            connectors.connector_record_batch("jsonl", ["{\"actor\":\"" + chr(0xD800) + "\"}"], 10)

    def test_jsonl_parser_limits_record_count(self) -> None:
        one = self.record("jsonl-1")
        two = self.record("jsonl-2", actor="other-worker")
        body = "\n".join(__import__("json").dumps(item) for item in (one, two))
        parsed = parse_json_lines(body, "source-synthetic", 2)
        self.assertEqual(len(parsed), 2)
        with self.assertRaises(ValidationError):
            parse_json_lines(body, "source-synthetic", 1)

    def test_registered_json_connector_ingests_under_its_own_source(self) -> None:
        with database(self.settings.database) as connection, transaction(connection):
            created = connectors.register_connector(
                connection, self.admin, "Endpoint agent feed", "json", "connector-create-request"
            )
        event = self.record("endpoint-source", source_id=created["id"], event_type="endpoint_inventory")
        with database(self.settings.database) as connection, transaction(connection):
            result = connectors.ingest_from_connector(
                connection, self.analyst, created["id"], [event], "connector-ingest-request", 100, 1000
            )
        self.assertEqual(result["accepted"], 1)
        with database(self.settings.database) as connection:
            saved = connection.execute("SELECT source_id FROM events WHERE actor='pipeline-worker'").fetchone()
        self.assertEqual(saved["source_id"], created["id"])

    def test_syslog_connector_uses_registry_identity_not_payload_identity(self) -> None:
        with database(self.settings.database) as connection, transaction(connection):
            source = connectors.register_connector(
                connection, self.admin, "Linux authentication stream", "syslog", "syslog-source-create"
            )
            result = connectors.ingest_from_connector(
                connection, self.analyst, source["id"],
                ["<34>Nov 10 12:42:01 auth-gateway sshd: Failed password for analyst from 198.51.100.19"],
                "syslog-ingestion-request", 100, 1000,
            )
        self.assertEqual(result["accepted"], 1)
        with database(self.settings.database) as connection:
            row = connection.execute(
                "SELECT source_id,event_type FROM events WHERE source_ip='198.51.100.19'"
            ).fetchone()
        self.assertEqual(row["source_id"], source["id"])
        self.assertEqual(row["event_type"], "auth_failure")

    def test_connector_registration_requires_tenant_administrator(self) -> None:
        with database(self.settings.database) as connection, transaction(connection):
            with self.assertRaises(PermissionError):
                connectors.register_connector(
                    connection, self.analyst, "Not allowed connector", "json", "denied-connector-create"
                )


if __name__ == "__main__":
    unittest.main()
