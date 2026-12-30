"""RFC 5424 framing, structured data, normalization, and ingest tests."""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from sentinel_soc import connectors
from sentinel_soc.config import Settings
from sentinel_soc.identity import Principal
from sentinel_soc.parsers import parse_connector_record
from sentinel_soc.rfc5424 import parse_rfc5424
from sentinel_soc.service import SentinelService
from sentinel_soc.storage import database, transaction
from sentinel_soc.validation import ValidationError


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class RFC5424ParserTests(unittest.TestCase):
    def valid_record(self, structured: str = "[meta@32473 user=\"alice\"]",
                     message: str = "Failed password for alice from 198.51.100.19") -> str:
        return ("<34>1 2026-12-01T12:00:00Z auth-gateway sshd 42 AUTH "
                f"{structured} {message}")

    def test_structured_user_ip_country_and_priority_are_normalized(self) -> None:
        record = self.valid_record(
            '[meta@32473 user="alice"][origin@32473 src="198.51.100.19" country="BR"]'
        )
        parsed = parse_rfc5424(record, "source-5424")
        self.assertEqual(parsed["source_id"], "source-5424")
        self.assertEqual(parsed["occurred_at"], "2026-12-01T12:00:00+00:00")
        self.assertEqual(parsed["event_type"], "auth_failure")
        self.assertEqual(parsed["outcome"], "failure")
        self.assertEqual(parsed["severity"], "CRITICAL")
        self.assertEqual(parsed["actor"], "alice")
        self.assertEqual(parsed["source_ip"], "198.51.100.19")
        self.assertEqual(parsed["country"], "BR")

    def test_connector_dispatch_uses_rfc5424_and_preserves_event_fingerprint(self) -> None:
        record = self.valid_record()
        event = parse_connector_record(record, "source-rfc")
        second = parse_connector_record(record, "source-rfc")
        self.assertEqual(event.event_type, "auth_failure")
        self.assertEqual(event.source_id, "source-rfc")
        self.assertEqual(len(event.fingerprint), 64)
        self.assertEqual(event.fingerprint, second.fingerprint)
        self.assertEqual(event.normalized["attributes"]["syslog_version"], 1)

    def test_auth_success_and_firewall_outcomes_are_classified(self) -> None:
        accepted = self.valid_record(message="Accepted password for mariana")
        blocked = self.valid_record(message="Firewall blocked remote connection")
        success = parse_rfc5424(accepted, "s")
        deny = parse_rfc5424(blocked, "s")
        self.assertEqual(success["event_type"], "auth_success")
        self.assertEqual(success["outcome"], "success")
        self.assertEqual(deny["event_type"], "network_blocked")
        self.assertEqual(deny["outcome"], "blocked")

    def test_structured_escape_sequences_are_decoded_without_breaking_framing(self) -> None:
        escaped = r'[meta@32473 note="quote\" slash\\ bracket\] done"]'
        parsed = parse_rfc5424(self.valid_record(escaped, "service started"), "s")
        note = parsed["attributes"]["structured_data"]["meta@32473"]["note"]
        self.assertEqual(note, 'quote" slash\\ bracket] done')
        self.assertEqual(parsed["event_type"], "system_message")
        self.assertEqual(parsed["outcome"], "unknown")

    def test_multiple_structured_elements_keep_their_parameter_namespaces(self) -> None:
        structured = '[one@32473 result="success"][two@32473 user="sara" source="203.0.113.22"]'
        parsed = parse_rfc5424(self.valid_record(structured, "Periodic health report"), "s")
        self.assertEqual(parsed["attributes"]["structured_data"]["one@32473"]["result"], "success")
        self.assertEqual(parsed["attributes"]["structured_data"]["two@32473"]["user"], "sara")
        self.assertEqual(parsed["actor"], "sara")
        self.assertEqual(parsed["source_ip"], "203.0.113.22")
        self.assertEqual(parsed["outcome"], "success")

    def test_nil_timestamp_and_nil_header_fields_use_safe_fallbacks(self) -> None:
        parsed = parse_rfc5424("<13>1 - - - - - -", "s")
        self.assertTrue(parsed["attributes"]["timestamp_missing"])
        self.assertTrue(parsed["occurred_at"].endswith("+00:00"))
        self.assertIsNone(parsed["actor"])
        self.assertIsNone(parsed["attributes"]["hostname"])
        self.assertEqual(parsed["event_type"], "system_message")

    def test_syslog_priority_severity_code_maps_across_the_standard_range(self) -> None:
        expected = ["CRITICAL", "CRITICAL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "INFO"]
        results = []
        for code in range(8):
            priority = 8 * 4 + code
            record = self.valid_record(message="periodic health check").replace("<34>1", f"<{priority}>1", 1)
            results.append(parse_rfc5424(record, "s")["attributes"]["severity_code"])
            self.assertEqual(parse_rfc5424(record, "s")["severity"], expected[code])
        self.assertEqual(results, list(range(8)))

    def test_priority_facility_and_message_metadata_are_retained(self) -> None:
        parsed = parse_rfc5424("<165>1 2026-12-01T12:00:00Z host app proc msg - Health check", "s")
        attrs = parsed["attributes"]
        self.assertEqual(attrs["facility_code"], 20)
        self.assertEqual(attrs["severity_code"], 5)
        self.assertEqual(attrs["hostname"], "host")
        self.assertEqual(attrs["app_name"], "app")
        self.assertEqual(attrs["process_id"], "proc")
        self.assertEqual(attrs["message_id"], "msg")
        self.assertEqual(attrs["message"], "Health check")

    def test_utf8_message_and_bom_are_supported_and_controls_are_sanitized(self) -> None:
        record = self.valid_record(message="\ufeffUsuário login success\x01 com segurança")
        parsed = parse_rfc5424(record, "s")
        self.assertEqual(parsed["event_type"], "auth_success")
        self.assertNotIn("\x01", parsed["attributes"]["message"])
        self.assertIn("Usuário", parsed["attributes"]["message"])

    def test_invalid_priority_version_and_header_shapes_fail_closed(self) -> None:
        invalid = (
            "<192>1 2026-12-01T12:00:00Z host app proc id - message",
            "<34>0 2026-12-01T12:00:00Z host app proc id - message",
            "<x>1 2026-12-01T12:00:00Z host app proc id - message",
            "<34>1 2026-12-01T12:00:00Z host app proc id",
            "<34>1 2026-12-01T12:00:00Z host  app proc id - message",
            "<34>1 2026-12-01T12:00:00Z host app proc id malformed",
        )
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_rfc5424(record, "s")

    def test_invalid_timestamp_and_invalid_header_tokens_are_rejected(self) -> None:
        invalid = (
            "<34>1 2026-12-01T12:00:00 host app proc id - message",
            "<34>1 2026-12-01T12:00:00Z host name app proc id - message",
            "<34>1 2026-12-01T12:00:00Z host app\x01 proc id - message",
        )
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_rfc5424(record, "s")

    def test_structured_data_rejects_duplicate_names_bad_escapes_and_open_quotes(self) -> None:
        invalid = (
            '[meta a="one" a="two"]',
            '[meta@32473 k="bad\\q"]',
            '[meta@32473 k="unclosed]',
            '[meta@32473 k=value]',
            '[meta@32473 k="one"][meta@32473 k="two"]',
        )
        for structured in invalid:
            record = self.valid_record(structured, "message")
            with self.subTest(structured=structured), self.assertRaises(ValidationError):
                parse_rfc5424(record, "s")

    def test_structured_data_field_count_and_value_length_are_bounded(self) -> None:
        too_many_elements = "".join(f"[sd{index} key=\"v\"]" for index in range(25))
        too_many_parameters = "[meta " + " ".join(f"p{index}=\"x\"" for index in range(65)) + "]"
        long_value = "[meta key=\"" + "x" * 2100 + "\"]"
        for structured in (too_many_elements, too_many_parameters, long_value):
            with self.subTest(size=len(structured)), self.assertRaises(ValidationError):
                parse_rfc5424(self.valid_record(structured, "message"), "s")

    def test_overlong_multiline_and_malformed_unicode_records_are_rejected(self) -> None:
        samples = (self.valid_record(message="x" * 6000), self.valid_record() + "\nextra",
                   self.valid_record() + "\ud800")
        for record in samples:
            with self.subTest(length=len(record)), self.assertRaises(ValidationError):
                parse_rfc5424(record, "s")

    def test_registered_syslog_connector_ingests_rfc5424_under_its_registry_id(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-rfc5424-") as folder:
            defaults = Settings.from_environment(PROJECT_ROOT)
            settings = replace(defaults, database=Path(folder) / "rfc5424.sqlite3")
            service = SentinelService(settings)
            with database(settings.database) as connection:
                users = connection.execute(
                    "SELECT id,tenant_id,username,role FROM users WHERE tenant_id=? AND username IN (?,?)",
                    ("tenant-demo", "admin", "analyst"),
                ).fetchall()
            principals = {
                row["username"]: Principal(row["id"], row["tenant_id"], row["username"], row["role"],
                                            f"csrf-{row['username']}-rfc")
                for row in users
            }
            with database(settings.database) as connection, transaction(connection):
                source = connectors.register_connector(
                    connection, principals["admin"], "RFC 5424 lab", "syslog", "rfc-create"
                )
            with database(settings.database) as connection, transaction(connection):
                result = connectors.ingest_from_connector(
                    connection, principals["analyst"], source["id"], [self.valid_record()],
                    "rfc-ingest", 20, 100,
                )
            self.assertEqual(result["accepted"], 1)
            with database(settings.database) as connection:
                saved = connection.execute(
                    "SELECT source_id,event_type,outcome FROM events WHERE tenant_id=?",
                    ("tenant-demo",),
                ).fetchone()
            self.assertEqual(saved["source_id"], source["id"])
            self.assertEqual(saved["event_type"], "auth_failure")
            self.assertEqual(saved["outcome"], "failure")


if __name__ == "__main__":
    unittest.main()
