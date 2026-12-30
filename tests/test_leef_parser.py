"""LEEF 1.0 and 2.0 parsing, bounds, redaction, and connector coverage."""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from sentinel_soc import connectors
from sentinel_soc.config import Settings
from sentinel_soc.identity import Principal
from sentinel_soc.leef import MAX_LEEF_BYTES, parse_leef
from sentinel_soc.parsers import parse_connector_record
from sentinel_soc.service import SentinelService
from sentinel_soc.storage import database, transaction
from sentinel_soc.validation import ValidationError


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class LEEFParserTests(unittest.TestCase):
    def leef_one(self, attributes: str | None = None) -> str:
        payload = attributes or (
            "devTime=2026-12-01T12:00:00Z\tsev=8\tusrName=alice\t"
            "src=198.51.100.22\tdst=10.0.0.9\tcat=Login Failure\tmsg=Failed login"
        )
        return f"LEEF:1.0|Acme|Identity|4.2|Login Failure|{payload}"

    def leef_two(self, payload: str, delimiter: str = "^") -> str:
        return f"LEEF:2.0|Acme|Firewall|7.1|FW-409|{delimiter}|{payload}"

    def test_leef_10_maps_identity_address_severity_and_time(self) -> None:
        parsed = parse_leef(self.leef_one(), "leef-source")
        self.assertEqual(parsed["source_id"], "leef-source")
        self.assertEqual(parsed["occurred_at"], "2026-12-01T12:00:00+00:00")
        self.assertEqual(parsed["event_type"], "auth_failure")
        self.assertEqual(parsed["severity"], "HIGH")
        self.assertEqual(parsed["outcome"], "failure")
        self.assertEqual(parsed["actor"], "alice")
        self.assertEqual(parsed["source_ip"], "198.51.100.22")
        self.assertEqual(parsed["destination_ip"], "10.0.0.9")
        self.assertEqual(parsed["attributes"]["device_vendor"], "Acme")

    def test_connector_dispatch_normalizes_leef_and_fingerprints_deterministically(self) -> None:
        record = self.leef_one()
        first = parse_connector_record(record, "source-leef")
        second = parse_connector_record(record, "source-leef")
        self.assertEqual(first.event_type, "auth_failure")
        self.assertEqual(first.source_id, "source-leef")
        self.assertEqual(first.fingerprint, second.fingerprint)
        self.assertEqual(len(first.fingerprint), 64)

    def test_leef_20_caret_delimiter_maps_firewall_decisions(self) -> None:
        payload = (
            "devTime=2026-12-01T12:00:00Z^sev=10^src=203.0.113.4^dst=10.0.0.4^"
            "cat=Firewall Blocked^action=deny^usrName=bob"
        )
        parsed = parse_leef(self.leef_two(payload), "s")
        self.assertEqual(parsed["event_type"], "network_blocked")
        self.assertEqual(parsed["outcome"], "blocked")
        self.assertEqual(parsed["severity"], "CRITICAL")
        self.assertEqual(parsed["actor"], "bob")
        self.assertEqual(parsed["source_ip"], "203.0.113.4")

    def test_leef_20_hex_delimiters_decode_tab_and_caret(self) -> None:
        tab_payload = "devTime=2026-12-01T12:00:00Z\tsev=4\tmsg=Service ready"
        caret_payload = "devTime=2026-12-01T12:00:00Z^sev=3^msg=Service ready"
        tab_event = parse_leef(self.leef_two(tab_payload, "x09"), "s")
        caret_event = parse_leef(self.leef_two(caret_payload, "0x5E"), "s")
        self.assertEqual(tab_event["severity"], "MEDIUM")
        self.assertEqual(caret_event["severity"], "LOW")
        self.assertEqual(tab_event["attributes"]["extension"]["msg"], "Service ready")
        self.assertEqual(caret_event["attributes"]["extension"]["msg"], "Service ready")

    def test_leef_20_escaped_custom_delimiter_stays_inside_the_value(self) -> None:
        payload = r"devTime=2026-12-01T12:00:00Z^sev=2^msg=prefix\^suffix^eventName=heartbeat"
        parsed = parse_leef(self.leef_two(payload), "s")
        self.assertEqual(parsed["attributes"]["extension"]["msg"], "prefix^suffix")
        self.assertEqual(parsed["event_type"], "security_event")
        self.assertEqual(parsed["severity"], "LOW")

    def test_login_success_and_privilege_events_are_recognized(self) -> None:
        success_line = self.leef_one(
            "devTime=2026-12-01T12:00:00Z\tsev=3\tcat=Login Success\tusrName=maria"
        ).replace("|Login Failure|", "|Login Success|", 1)
        privilege_line = self.leef_one(
            "devTime=2026-12-01T12:00:00Z\tsev=6\tmsg=Administrator role granted\tusrName=operator"
        ).replace("|Login Failure|", "|Role Granted|", 1)
        success = parse_leef(success_line, "s")
        privilege = parse_leef(privilege_line, "s")
        self.assertEqual(success["event_type"], "auth_success")
        self.assertEqual(success["outcome"], "success")
        self.assertEqual(privilege["event_type"], "privilege_change")
        self.assertEqual(privilege["actor"], "operator")

    def test_missing_vendor_timestamp_uses_ingest_time_and_marks_the_fallback(self) -> None:
        line = self.leef_one("cat=Service Health\tsev=1").replace("|Login Failure|", "|Service Health|", 1)
        parsed = parse_leef(line, "s")
        self.assertTrue(parsed["attributes"]["timestamp_missing"])
        self.assertTrue(parsed["occurred_at"].endswith("+00:00"))
        self.assertEqual(parsed["event_type"], "security_event")
        self.assertEqual(parsed["severity"], "LOW")

    def test_event_time_requires_a_valid_timezone_aware_timestamp(self) -> None:
        for value in ("2026-12-01T12:00:00", "2026-99-01T12:00:00Z", "tomorrow"):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                parse_leef(self.leef_one(f"devTime={value}\tsev=5"), "s")

    def test_numeric_severity_range_and_named_values_are_checked(self) -> None:
        levels = {0: "INFO", 2: "LOW", 5: "MEDIUM", 8: "HIGH", 10: "CRITICAL"}
        for numeric, expected in levels.items():
            line = self.leef_one(f"devTime=2026-12-01T12:00:00Z\tsev={numeric}")
            line = line.replace("|Login Failure|", "|Health Event|", 1)
            parsed = parse_leef(line, "s")
            self.assertEqual(parsed["severity"], expected)
        named_line = self.leef_one("devTime=2026-12-01T12:00:00Z\tsev=critical")
        named = parse_leef(named_line.replace("|Login Failure|", "|Health Event|", 1), "s")
        self.assertEqual(named["severity"], "CRITICAL")
        with self.assertRaises(ValidationError):
            parse_leef(self.leef_one("devTime=2026-12-01T12:00:00Z\tsev=11"), "s")

    def test_duplicate_keys_and_malformed_key_value_pairs_are_rejected(self) -> None:
        for payload in ("sev=4\tsev=5", "sev", "=empty", "bad key=value"):
            with self.subTest(payload=payload), self.assertRaises(ValidationError):
                parse_leef(self.leef_one(payload), "s")

    def test_version_headers_and_delimiter_declarations_are_validated(self) -> None:
        malformed = (
            "LEEF:3.0|Vendor|Product|1|ID|sev=4",
            "LEEF:1.0|Vendor|Product|1|ID",
            "LEEF:2.0|Vendor|Product|1|ID|nope|sev=4",
            "LEEF:2.0|Vendor|Product|1|ID|x1000|sev=4",
            "LEEF:1.0|Vendor||1|ID|sev=4",
        )
        for record in malformed:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_leef(record, "s")

    def test_attribute_count_value_length_and_record_size_are_bounded(self) -> None:
        many = "\t".join(f"k{index}=v" for index in range(130))
        long_value = "msg=" + "x" * 4_100
        with self.assertRaises(ValidationError):
            parse_leef(self.leef_one(many), "s")
        with self.assertRaises(ValidationError):
            parse_leef(self.leef_one(long_value), "s")
        with self.assertRaises(ValidationError):
            parse_leef("LEEF:1.0|V|P|1|ID|msg=" + "x" * MAX_LEEF_BYTES, "s")

    def test_redaction_masks_credentials_before_persisted_event_serialization(self) -> None:
        line = self.leef_one(
            "devTime=2026-12-01T12:00:00Z\tsev=5\tusrName=alice\tpassword=demo-secret"
        )
        event = parse_connector_record(line, "source-safe-leef")
        self.assertEqual(event.normalized["attributes"]["extension"]["password"], "[REDACTED]")
        self.assertNotIn("demo-secret", str(event.raw))
        self.assertNotIn("demo-secret", str(event.normalized))

    def test_newline_control_and_invalid_unicode_records_are_rejected(self) -> None:
        invalid = (self.leef_one() + "\nextra", self.leef_one() + "\x00", self.leef_one() + "\ud800")
        for record in invalid:
            with self.subTest(size=len(record)), self.assertRaises(ValidationError):
                parse_leef(record, "s")

    def test_registered_leef_connector_keeps_events_within_registry_identity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-leef-") as folder:
            settings = replace(Settings.from_environment(PROJECT_ROOT), database=Path(folder) / "leef.sqlite3")
            SentinelService(settings)
            with database(settings.database) as connection:
                rows = connection.execute(
                    "SELECT id,tenant_id,username,role FROM users WHERE tenant_id=? AND username IN (?,?)",
                    ("tenant-demo", "admin", "analyst"),
                ).fetchall()
            principals = {row["username"]: Principal(
                row["id"], row["tenant_id"], row["username"], row["role"], "csrf-leef-test"
            ) for row in rows}
            with database(settings.database) as connection, transaction(connection):
                source = connectors.register_connector(
                    connection, principals["admin"], "LEEF demonstration feed", "leef", "leef-register"
                )
            with database(settings.database) as connection, transaction(connection):
                result = connectors.ingest_from_connector(
                    connection, principals["analyst"], source["id"], [self.leef_one()],
                    "leef-ingest", 20, 100,
                )
            self.assertEqual(result["accepted"], 1)
            with database(settings.database) as connection:
                saved = connection.execute(
                    "SELECT source_id,event_type FROM events WHERE tenant_id=?",
                    ("tenant-demo",),
                ).fetchone()
            self.assertEqual(saved["source_id"], source["id"])
            self.assertEqual(saved["event_type"], "auth_failure")


if __name__ == "__main__":
    unittest.main()
