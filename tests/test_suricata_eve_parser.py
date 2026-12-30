"""Suricata EVE parsing, classification, and sensitive-field handling."""

from __future__ import annotations

import unittest

from sentinel_soc.parsers import parse_connector_record
from sentinel_soc.suricata_eve import is_suricata_event, parse_suricata_event
from sentinel_soc.validation import ValidationError


class SuricataEveParserTests(unittest.TestCase):
    def event(self, kind: str = "alert", **overrides: object) -> dict[str, object]:
        record: dict[str, object] = {
            "timestamp": "2026-12-10T14:25:36.123456+00:00",
            "event_type": kind,
            "src_ip": "192.0.2.15",
            "src_port": 51515,
            "dest_ip": "198.51.100.20",
            "dest_port": 443,
            "proto": "TCP",
            "app_proto": "tls",
            "event_id": "eve-synthetic-42",
            "flow_id": 922337,
            "alert": {
                "action": "allowed",
                "signature": "ET POLICY Synthetic indicator review",
                "category": "Potentially Bad Traffic",
                "signature_id": 900001,
                "rev": 2,
                "severity": 2,
            },
        }
        record.update(overrides)
        return record

    def test_discriminator_and_generic_parser_dispatch_alert_records(self) -> None:
        record = self.event()
        self.assertTrue(is_suricata_event(record))
        parsed = parse_connector_record(record, "sensor-source")
        self.assertEqual(parsed.source_id, "sensor-source")
        self.assertEqual(parsed.event_type, "network_alert")
        self.assertEqual(parsed.severity, "MEDIUM")
        self.assertEqual(parsed.source_ip, "192.0.2.15")
        self.assertEqual(parsed.destination_ip, "198.51.100.20")

    def test_alert_action_and_severity_codes_map_to_defensive_outcomes(self) -> None:
        cases = (
            ("allowed", 1, "network_alert", "allowed", "HIGH"),
            ("blocked", 2, "network_blocked", "blocked", "MEDIUM"),
            ("dropped", 3, "network_blocked", "blocked", "LOW"),
            ("unknown-action", 9, "network_alert", "unknown", "INFO"),
        )
        for action, code, kind, outcome, severity in cases:
            with self.subTest(action=action, code=code):
                parsed = parse_suricata_event(
                    self.event(alert={"action": action, "signature": "Synthetic policy match", "severity": code}), "s"
                )
                self.assertEqual((parsed["event_type"], parsed["outcome"], parsed["severity"]),
                                 (kind, outcome, severity))

    def test_malware_signatures_are_classified_without_executing_content(self) -> None:
        parsed = parse_suricata_event(
            self.event(alert={"action": "allowed", "signature": "Synthetic malware indicator", "severity": 1}), "s"
        )
        self.assertEqual(parsed["event_type"], "malware_detected")
        self.assertEqual(parsed["severity"], "HIGH")

    def test_non_alert_sensor_event_types_map_to_distinct_event_categories(self) -> None:
        expected = {
            "anomaly": "network_anomaly", "dns": "dns_observation", "fileinfo": "file_observation",
            "flow": "network_flow", "http": "web_request", "stats": "sensor_stats", "tls": "tls_observation",
        }
        for source_type, normalized_type in expected.items():
            with self.subTest(source_type=source_type):
                parsed = parse_suricata_event(self.event(source_type, alert={}), "s")
                self.assertEqual(parsed["event_type"], normalized_type)
                self.assertEqual(parsed["outcome"], "unknown")

    def test_http_statuses_distinguish_denials_failures_and_success(self) -> None:
        cases = ((200, "web_request", "success", "INFO"), (403, "web_access_denied", "failure", "MEDIUM"),
                 (404, "web_request", "failure", "LOW"), (503, "web_server_error", "failure", "HIGH"))
        for status, kind, outcome, severity in cases:
            with self.subTest(status=status):
                parsed = parse_suricata_event(
                    self.event("http", alert={}, http={"status": status, "url": "/health"}), "s"
                )
                self.assertEqual((parsed["event_type"], parsed["outcome"], parsed["severity"]),
                                 (kind, outcome, severity))

    def test_http_url_query_secrets_are_removed_but_useful_fields_remain(self) -> None:
        parsed = parse_suricata_event(self.event(
            "http", alert={}, http={"hostname": "portal.example.test", "url": "/account?token=private",
                                    "http_method": "GET", "protocol": "HTTP/1.1", "status": 200,
                                    "http_user_agent": "synthetic-monitor"}), "s")
        details = parsed["attributes"]["http"]
        self.assertEqual(details["url_path"], "/account")
        self.assertEqual(details["hostname"], "portal.example.test")
        self.assertNotIn("private", str(parsed))

    def test_dns_tls_and_flow_details_are_mapped_to_bounded_attributes(self) -> None:
        parsed = parse_suricata_event(self.event(
            "flow", alert={}, dns={"rrname": "status.example.test", "rrtype": "A", "rcode": "NOERROR"},
            tls={"sni": "status.example.test", "version": "TLS 1.3", "subject": "CN=synthetic"},
            flow={"pkts_toserver": 4, "pkts_toclient": 5, "bytes_toserver": 800, "bytes_toclient": 1200}), "s")
        self.assertEqual(parsed["attributes"]["dns"]["query"], "status.example.test")
        self.assertEqual(parsed["attributes"]["tls"]["version"], "TLS 1.3")
        self.assertEqual(parsed["attributes"]["flow"]["bytes_to_client"], 1200)

    def test_event_and_flow_identifiers_and_protocol_labels_are_preserved(self) -> None:
        parsed = parse_suricata_event(self.event(), "s")
        self.assertEqual(parsed["attributes"]["event_id"], "eve-synthetic-42")
        self.assertEqual(parsed["attributes"]["flow_id"], 922337)
        self.assertEqual(parsed["attributes"]["protocol"], "TCP")
        self.assertEqual(parsed["attributes"]["app_protocol"], "tls")

    def test_ipv6_addresses_are_canonicalized(self) -> None:
        parsed = parse_suricata_event(self.event(src_ip="2001:0db8::15", dest_ip="2001:db8::20"), "s")
        self.assertEqual(parsed["source_ip"], "2001:db8::15")
        self.assertEqual(parsed["destination_ip"], "2001:db8::20")

    def test_invalid_timestamp_addresses_and_alert_shape_are_rejected(self) -> None:
        invalid = (
            self.event(timestamp="yesterday"), self.event(src_ip="192.0.2.999"),
            self.event(alert="malformed"), self.event("alert", alert={"action": "allowed"}),
        )
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_suricata_event(record, "s")

    def test_bad_ports_identifiers_and_alert_severity_are_rejected(self) -> None:
        invalid = (self.event(src_port=65536), self.event(dest_port=-1), self.event(flow_id=-1),
                   self.event(alert={"signature": "test", "severity": 256}))
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_suricata_event(record, "s")

    def test_event_type_and_nested_detail_objects_are_validated(self) -> None:
        invalid = (self.event("unknown-event"), self.event(http=[]), self.event(dns="bad"),
                   self.event(tls=[]), self.event(flow=[]))
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_suricata_event(record, "s")

    def test_http_status_method_and_optional_text_have_field_limits(self) -> None:
        invalid = (
            self.event("http", http={"status": 99}),
            self.event("http", http={"http_method": "X" * 17}),
            self.event("dns", dns={"rrname": "d" * 254}),
        )
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_suricata_event(record, "s")

    def test_nested_event_depth_is_bounded_before_detail_mapping(self) -> None:
        nested: object = "leaf"
        for _ in range(12):
            nested = {"child": nested}
        with self.assertRaises(ValidationError):
            parse_suricata_event(self.event(custom=nested), "s")

    def test_empty_optional_details_are_supported_without_invented_values(self) -> None:
        parsed = parse_suricata_event(self.event("flow", alert={}, http=None, dns=None, tls=None, flow=None), "s")
        self.assertEqual(parsed["attributes"]["http"], {})
        self.assertEqual(parsed["attributes"]["dns"], {})
        self.assertEqual(parsed["attributes"]["tls"], {})
        self.assertEqual(parsed["attributes"]["flow"], {})
        self.assertIsNone(parsed["actor"])

    def test_normalization_redacts_sensitive_labels_embedded_in_eve_details(self) -> None:
        parsed = parse_connector_record(self.event(
            "http", alert={}, http={"http_user_agent": "token=synthetic-private"}), "s")
        rendered = str(parsed.as_dict())
        self.assertNotIn("synthetic-private", rendered)
        self.assertEqual(parsed.normalized["attributes"]["http"]["user_agent"], "token=[REDACTED]")


if __name__ == "__main__":
    unittest.main()
