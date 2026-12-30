"""Behavioral and malformed-input coverage for the CEF connector."""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from sentinel_soc import connectors
from sentinel_soc.cef import MAX_CEF_BYTES, parse_cef
from sentinel_soc.config import Settings
from sentinel_soc.identity import Principal
from sentinel_soc.parsers import parse_connector_record
from sentinel_soc.service import SentinelService
from sentinel_soc.storage import database, transaction
from sentinel_soc.validation import ValidationError


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class CEFParserTests(unittest.TestCase):
    def record(self, extension: str = "") -> str:
        base = "CEF:0|Acme\\|Security|Gateway|5.2|AUTH-17|Failed login|8"
        return f"{base}|{extension}" if extension else f"{base}|rt=2026-12-01T12:00:00Z"

    def test_header_escape_and_normalized_failure_fields(self) -> None:
        event = parse_cef(self.record("rt=2026-12-01T12:00:00Z src=198.51.100.8 dst=10.0.0.2 suser=alice"), "cef-source")
        self.assertEqual(event["source_id"], "cef-source")
        self.assertEqual(event["event_type"], "auth_failure")
        self.assertEqual(event["severity"], "HIGH")
        self.assertEqual(event["outcome"], "failure")
        self.assertEqual(event["source_ip"], "198.51.100.8")
        self.assertEqual(event["destination_ip"], "10.0.0.2")
        self.assertEqual(event["actor"], "alice")
        self.assertEqual(event["attributes"]["device_vendor"], "Acme|Security")

    def test_parser_normalizes_iso_timestamps_and_numeric_offsets(self) -> None:
        plain = parse_cef(self.record("rt=2026-12-01T12:00:00+02:00"), "source-iso")
        epoch = parse_cef(self.record("rt=1796126400000"), "source-epoch")
        self.assertEqual(plain["occurred_at"], "2026-12-01T10:00:00+00:00")
        self.assertTrue(epoch["occurred_at"].endswith("+00:00"))
        self.assertNotEqual(plain["occurred_at"], "")
        self.assertNotIn("+02:00", plain["occurred_at"])

    def test_authentication_success_and_malware_signatures_are_classified(self) -> None:
        success_line = "CEF:0|Vendor|Identity|1|ID-1|Successful login|3|rt=2026-12-01T12:00:00Z"
        malware_line = "CEF:0|Vendor|EDR|1|EDR-5|Ransomware detected|10|rt=2026-12-01T12:00:00Z"
        success = parse_cef(success_line, "source-a")
        malware = parse_cef(malware_line, "source-b")
        self.assertEqual(success["event_type"], "auth_success")
        self.assertEqual(success["outcome"], "success")
        self.assertEqual(malware["event_type"], "malware_detected")
        self.assertEqual(malware["severity"], "CRITICAL")

    def test_network_policy_terms_set_distinct_event_types(self) -> None:
        denied = parse_cef("CEF:0|Net|FW|1|F-1|Firewall blocked connection|7|rt=2026-12-01T12:00:00Z", "s")
        allowed = parse_cef("CEF:0|Net|FW|1|F-2|Firewall accept connection|4|rt=2026-12-01T12:00:00Z", "s")
        self.assertEqual(denied["event_type"], "network_blocked")
        self.assertEqual(denied["outcome"], "blocked")
        self.assertEqual(allowed["event_type"], "network_allowed")
        self.assertEqual(allowed["outcome"], "allowed")

    def test_privilege_change_and_default_event_classifications(self) -> None:
        privilege = parse_cef("CEF:0|IAM|Directory|4|P-1|Administrator granted|6|rt=2026-12-01T12:00:00Z", "s")
        generic = parse_cef("CEF:0|Vendor|Device|4|G-1|Policy signal|2|rt=2026-12-01T12:00:00Z", "s")
        self.assertEqual(privilege["event_type"], "privilege_change")
        self.assertEqual(privilege["severity"], "MEDIUM")
        self.assertEqual(generic["event_type"], "security_alert")
        self.assertEqual(generic["severity"], "LOW")

    def test_extension_unescapes_spaces_equals_pipes_and_backslashes(self) -> None:
        escaped = self.record(r"rt=2026-12-01T12:00:00Z msg=path\=one\|two\\three\nnext")
        parsed = parse_connector_record(escaped, "source-escape")
        message = parsed.normalized["attributes"]["extension"]["msg"]
        self.assertEqual(message, "path=one|two\\three next")
        self.assertEqual(parsed.source_id, "source-escape")
        self.assertIn("signature_id", parsed.normalized["attributes"])

    def test_duplicate_keys_and_unkeyed_extension_text_are_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            parse_cef(self.record("rt=2026-12-01T12:00:00Z rt=2026-12-01T13:00:00Z"), "s")
        with self.assertRaises(ValidationError):
            parse_cef("CEF:0|Vendor|Product|1|ID|Name|4|unkeyed rt=2026-12-01T12:00:00Z", "s")
        with self.assertRaises(ValidationError):
            parse_cef(self.record("not-a-keyed-extension"), "s")

    def test_malformed_headers_versions_and_severities_are_rejected(self) -> None:
        samples = (
            "CEF:0|Vendor|Product|1|ID|Name|11|rt=2026-12-01T12:00:00Z",
            "CEF:x|Vendor|Product|1|ID|Name|4|rt=2026-12-01T12:00:00Z",
            "CEF:0|Vendor|Product|1|ID|Name|4",
            "CEF:0|Vendor||1|ID|Name|4|rt=2026-12-01T12:00:00Z",
        )
        for sample in samples:
            with self.subTest(sample=sample), self.assertRaises(ValidationError):
                parse_cef(sample, "s")
        with self.assertRaises(ValidationError):
            parse_cef("CEF:0|Vendor|Product|1|ID|Name|urgent|rt=2026-12-01T12:00:00Z", "s")

    def test_input_size_line_controls_and_bad_dates_are_rejected(self) -> None:
        for sample in ("CEF:0|Vendor|Product|1|ID|Name|4|rt=2026-12-01T12:00:00Z\nextra",
                       self.record("rt=not-a-date"), "x" * (MAX_CEF_BYTES + 1)):
            with self.subTest(length=len(sample)), self.assertRaises(ValidationError):
                parse_cef(sample, "s")
        with self.assertRaises(ValidationError):
            parse_cef(self.record("rt=2026-12-01T12:00:00Z\x00"), "s")
        with self.assertRaises(ValidationError):
            parse_cef(self.record("rt=2026-12-01T12:00:00Z") + "\ud800", "s")
        with self.assertRaises(ValidationError):
            connectors.connector_record_batch("cef", ["\ud800"], 10)

    def test_extension_field_and_value_limits_protect_the_parser(self) -> None:
        many = " ".join(f"k{index}=value" for index in range(100))
        long_value = "msg=" + "x" * 4100
        with self.assertRaises(ValidationError):
            parse_cef(self.record("rt=2026-12-01T12:00:00Z " + many), "s")
        with self.assertRaises(ValidationError):
            parse_cef(self.record("rt=2026-12-01T12:00:00Z " + long_value), "s")

    def test_sensitive_extension_values_are_redacted_by_normalizer(self) -> None:
        raw = self.record("rt=2026-12-01T12:00:00Z suser=alice password=temporary-secret "
                          "cs2Label=access_token cs2=token-value")
        event = parse_connector_record(raw, "source-redaction")
        extensions = event.normalized["attributes"]["extension"]
        self.assertEqual(extensions["password"], "[REDACTED]")
        self.assertEqual(extensions["cs2"], "[REDACTED]")
        self.assertNotIn("temporary-secret", str(event.raw))
        self.assertNotIn("token-value", str(event.normalized))

    def test_country_and_address_validation_remain_shared_with_event_model(self) -> None:
        invalid_ip = self.record("rt=2026-12-01T12:00:00Z src=999.0.0.1")
        invalid_country = self.record("rt=2026-12-01T12:00:00Z sourceCountry=Brazil")
        for sample in (invalid_ip, invalid_country):
            with self.subTest(sample=sample), self.assertRaises(ValidationError):
                parse_connector_record(sample, "source-validation")

    def test_registered_cef_connector_ingests_and_rejects_source_spoofing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-cef-") as folder:
            defaults = Settings.from_environment(PROJECT_ROOT)
            settings = replace(defaults, database=Path(folder) / "cef.sqlite3")
            service = SentinelService(settings)
            with database(settings.database) as connection:
                row = connection.execute(
                    "SELECT id,tenant_id,username,role FROM users WHERE tenant_id=? AND username=?",
                    ("tenant-demo", "admin"),
                ).fetchone()
                admin = Principal(row["id"], row["tenant_id"], row["username"], row["role"], "csrf-cef-admin")
                analyst_row = connection.execute(
                    "SELECT id,tenant_id,username,role FROM users WHERE tenant_id=? AND username=?",
                    ("tenant-demo", "analyst"),
                ).fetchone()
                analyst = Principal(analyst_row["id"], analyst_row["tenant_id"],
                                    analyst_row["username"], analyst_row["role"], "csrf-cef-analyst")
            with database(settings.database) as connection, transaction(connection):
                source = connectors.register_connector(connection, admin, "CEF lab", "cef", "cef-register")
            with database(settings.database) as connection, transaction(connection):
                result = connectors.ingest_from_connector(
                    connection, analyst, source["id"], [self.record("rt=2026-12-01T12:00:00Z")],
                    "cef-ingest", 20, 100,
                )
                self.assertEqual(result["accepted"], 1)
                self.assertEqual(result["rejected"], [])
                result = connectors.ingest_from_connector(
                    connection, analyst, source["id"],
                    ["CEF:0|Vendor|Product|1|ID|Failed login|8|source_id=spoof rt=2026-12-01T12:00:01Z"],
                    "cef-spoof", 20, 100,
                )
                self.assertEqual(result["accepted"], 1)
            with database(settings.database) as connection:
                saved = connection.execute(
                    "SELECT source_id,event_type,severity,normalized_json FROM events WHERE tenant_id=?",
                    ("tenant-demo",),
                ).fetchall()
            self.assertEqual(len(saved), 2)
            self.assertTrue(all(row["source_id"] == source["id"] for row in saved))
            self.assertTrue(all(row["event_type"] == "auth_failure" for row in saved))
            self.assertTrue(all(row["severity"] == "HIGH" for row in saved))
            spoofed_extension = next(row for row in saved if '"source_id": "spoof"' in row["normalized_json"])
            self.assertEqual(spoofed_extension["source_id"], source["id"])


if __name__ == "__main__":
    unittest.main()
