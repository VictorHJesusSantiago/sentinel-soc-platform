"""Apache combined access-log normalization and connector tests."""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from sentinel_soc import connectors
from sentinel_soc.apache import MAX_APACHE_BYTES, parse_apache_combined
from sentinel_soc.config import Settings
from sentinel_soc.identity import Principal
from sentinel_soc.parsers import parse_connector_record
from sentinel_soc.service import SentinelService
from sentinel_soc.storage import database, transaction
from sentinel_soc.validation import ValidationError


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class ApacheCombinedParserTests(unittest.TestCase):
    def line(self, request: str = "GET /home HTTP/1.1", status: int = 200,
             response_bytes: str = "2326", remote: str = "192.0.2.40",
             user: str = "analyst", referer: str = "http://example.invalid/start",
             agent: str = "SyntheticBrowser/1.0", timestamp: str = "11/Dec/2026:12:00:00 -0300") -> str:
        return (f'{remote} - {user} [{timestamp}] "{request}" {status} {response_bytes} '
                f'"{referer}" "{agent}"')

    def test_combined_fields_become_a_normalized_web_event(self) -> None:
        parsed = parse_apache_combined(self.line(), "apache-source")
        self.assertEqual(parsed["source_id"], "apache-source")
        self.assertEqual(parsed["occurred_at"], "2026-12-11T15:00:00+00:00")
        self.assertEqual(parsed["event_type"], "web_request")
        self.assertEqual(parsed["severity"], "INFO")
        self.assertEqual(parsed["outcome"], "success")
        self.assertEqual(parsed["actor"], "analyst")
        self.assertEqual(parsed["source_ip"], "192.0.2.40")
        self.assertEqual(parsed["attributes"]["http_method"], "GET")
        self.assertEqual(parsed["attributes"]["response_status"], 200)
        self.assertEqual(parsed["attributes"]["response_bytes"], 2326)

    def test_query_strings_and_referer_authority_are_not_persisted(self) -> None:
        raw = self.line(
            "GET /login?password=private-value&token=query-token HTTP/1.1", 200,
            referer="https://user:private-value@example.invalid/start?access_token=ref-token#fragment",
        )
        parsed = parse_connector_record(raw, "apache-safe")
        attributes = parsed.normalized["attributes"]
        serialized = str(parsed.raw) + str(parsed.normalized)
        self.assertEqual(attributes["request_path"], "/login")
        self.assertEqual(attributes["referer"], "/start")
        self.assertNotIn("private-value", serialized)
        self.assertNotIn("query-token", serialized)
        self.assertNotIn("ref-token", serialized)

    def test_denied_responses_and_server_errors_get_distinct_severity(self) -> None:
        denied = parse_apache_combined(self.line("POST /admin HTTP/1.1", 403), "s")
        throttled = parse_apache_combined(self.line("GET /api HTTP/1.1", 429), "s")
        failure = parse_apache_combined(self.line("GET /health HTTP/1.1", 503), "s")
        self.assertEqual((denied["event_type"], denied["outcome"], denied["severity"]),
                         ("web_access_denied", "blocked", "MEDIUM"))
        self.assertEqual(throttled["outcome"], "blocked")
        self.assertEqual((failure["event_type"], failure["outcome"], failure["severity"]),
                         ("web_server_error", "failure", "HIGH"))

    def test_other_client_errors_remain_visible_without_false_auth_claims(self) -> None:
        not_found = parse_apache_combined(self.line("GET /missing HTTP/1.1", 404), "s")
        redirect = parse_apache_combined(self.line("GET /old HTTP/1.1", 302), "s")
        self.assertEqual(not_found["event_type"], "web_request")
        self.assertEqual(not_found["outcome"], "unknown")
        self.assertEqual(not_found["severity"], "LOW")
        self.assertEqual(redirect["outcome"], "success")

    def test_unix_wildcard_request_and_dash_fields_are_supported(self) -> None:
        parsed = parse_apache_combined(
            self.line("OPTIONS * HTTP/1.1", 204, "-", "198.51.100.8", "-", "-", "-"), "s"
        )
        attrs = parsed["attributes"]
        self.assertIsNone(parsed["actor"])
        self.assertIsNone(attrs["response_bytes"])
        self.assertIsNone(attrs["referer"])
        self.assertEqual(attrs["request_path"], "*")
        self.assertEqual(attrs["http_method"], "OPTIONS")

    def test_hostnames_are_retained_but_not_misrepresented_as_source_ips(self) -> None:
        parsed = parse_apache_combined(self.line(remote="client.example.invalid"), "s")
        self.assertIsNone(parsed["source_ip"])
        self.assertEqual(parsed["attributes"]["remote_host"], "client.example.invalid")
        self.assertEqual(parsed["event_type"], "web_request")

    def test_ipv6_remote_addresses_are_canonicalized(self) -> None:
        parsed = parse_apache_combined(self.line(remote="2001:0db8::40"), "s")
        self.assertEqual(parsed["source_ip"], "2001:db8::40")
        self.assertEqual(parsed["attributes"]["remote_host"], "2001:0db8::40")

    def test_escaped_quotes_are_decoded_without_changing_the_log_frame(self) -> None:
        parsed = parse_apache_combined(self.line(agent=r'Browser\" Lab\\ Edition'), "s")
        self.assertEqual(parsed["attributes"]["user_agent"], 'Browser" Lab\\ Edition')
        self.assertEqual(parsed["event_type"], "web_request")

    def test_request_method_path_and_protocol_are_stored_as_separate_fields(self) -> None:
        parsed = parse_apache_combined(self.line("PROPFIND /dav/resource HTTP/1.1"), "s")
        attrs = parsed["attributes"]
        self.assertEqual(attrs["http_method"], "PROPFIND")
        self.assertEqual(attrs["request_path"], "/dav/resource")
        self.assertEqual(attrs["http_protocol"], "HTTP/1.1")
        self.assertNotIn("?", attrs["request_path"])

    def test_absolute_proxy_targets_keep_only_path_and_strip_query(self) -> None:
        parsed = parse_apache_combined(
            self.line("GET https://origin.example.invalid/v1/items?token=secret HTTP/1.1"), "s"
        )
        self.assertEqual(parsed["attributes"]["request_path"], "/v1/items")
        self.assertNotIn("origin.example.invalid", str(parsed["attributes"]))
        self.assertNotIn("secret", str(parsed["attributes"]))

    def test_agent_and_user_fields_are_redacted_and_length_bounded(self) -> None:
        raw = self.line(agent="Agent password=agent-secret token=agent-token")
        event = parse_connector_record(raw, "apache-redaction")
        serialized = str(event.raw) + str(event.normalized)
        self.assertNotIn("agent-secret", serialized)
        self.assertNotIn("agent-token", serialized)
        self.assertIn("[REDACTED]", serialized)

    def test_bad_calendar_values_and_missing_timezone_are_rejected(self) -> None:
        for value in ("32/Dec/2026:12:00:00 -0300", "11/Dec/2026:12:00:00", "yesterday"):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                parse_apache_combined(self.line(timestamp=value), "s")

    def test_invalid_request_status_address_and_byte_counts_are_rejected(self) -> None:
        invalid = (
            self.line("GET /path HTTP/x"),
            self.line("GET /path", 200),
            self.line("GET /path HTTP/1.1", 99),
            self.line(remote="999.1.2.3"),
            self.line(response_bytes="9999999999999999999"),
        )
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_apache_combined(record, "s")

    def test_malformed_frames_controls_size_and_unicode_fail_closed(self) -> None:
        invalid = ("not an Apache log", self.line() + "\nextra", self.line() + "\x00",
                   self.line() + "\ud800", "x" * (MAX_APACHE_BYTES + 1))
        for record in invalid:
            with self.subTest(length=len(record)), self.assertRaises(ValidationError):
                parse_apache_combined(record, "s")

    def test_registered_apache_connector_persists_registry_source_and_event_type(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-apache-") as folder:
            settings = replace(Settings.from_environment(PROJECT_ROOT), database=Path(folder) / "apache.sqlite3")
            SentinelService(settings)
            with database(settings.database) as connection:
                rows = connection.execute(
                    "SELECT id,tenant_id,username,role FROM users WHERE tenant_id=? AND username IN (?,?)",
                    ("tenant-demo", "admin", "analyst"),
                ).fetchall()
            principals = {row["username"]: Principal(
                row["id"], row["tenant_id"], row["username"], row["role"], "csrf-apache-test"
            ) for row in rows}
            with database(settings.database) as connection, transaction(connection):
                source = connectors.register_connector(
                    connection, principals["admin"], "Apache combined feed", "apache", "apache-register"
                )
            with database(settings.database) as connection, transaction(connection):
                result = connectors.ingest_from_connector(
                    connection, principals["analyst"], source["id"], [self.line()],
                    "apache-ingest", 20, 100,
                )
            self.assertEqual(result["accepted"], 1)
            with database(settings.database) as connection:
                saved = connection.execute(
                    "SELECT source_id,event_type,source_ip FROM events WHERE tenant_id=?",
                    ("tenant-demo",),
                ).fetchone()
            self.assertEqual(saved["source_id"], source["id"])
            self.assertEqual(saved["event_type"], "web_request")
            self.assertEqual(saved["source_ip"], "192.0.2.40")


if __name__ == "__main__":
    unittest.main()
