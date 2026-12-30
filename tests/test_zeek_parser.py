"""Zeek JSON log normalization for passive network monitoring."""

from __future__ import annotations

import unittest

from sentinel_soc.parsers import parse_connector_record
from sentinel_soc.validation import ValidationError
from sentinel_soc.zeek import is_zeek_record, parse_zeek_record


class ZeekParserTests(unittest.TestCase):
    def record(self, path: str = "conn", **overrides: object) -> dict[str, object]:
        value: dict[str, object] = {
            "_path": path,
            "ts": 1796895000.123456,
            "uid": "CsyntheticFlow123",
            "id.orig_h": "192.0.2.40",
            "id.orig_p": 51515,
            "id.resp_h": "198.51.100.50",
            "id.resp_p": 443,
            "proto": "tcp",
            "service": "ssl",
            "duration": 0.125,
            "orig_bytes": 400,
            "resp_bytes": 900,
            "orig_pkts": 4,
            "resp_pkts": 5,
            "conn_state": "SF",
            "history": "ShADadFf",
        }
        value.update(overrides)
        return value

    def test_discriminator_and_generic_parser_normalize_connection_records(self) -> None:
        record = self.record()
        self.assertTrue(is_zeek_record(record))
        parsed = parse_connector_record(record, "zeek-source")
        self.assertEqual(parsed.source_id, "zeek-source")
        self.assertEqual(parsed.event_type, "network_connection")
        self.assertEqual(parsed.source_ip, "192.0.2.40")
        self.assertEqual(parsed.destination_ip, "198.51.100.50")
        self.assertEqual(parsed.normalized["attributes"]["uid"], "CsyntheticFlow123")

    def test_connection_rejections_are_visible_as_blocked_medium_severity(self) -> None:
        parsed = parse_zeek_record(self.record(conn_state="REJ"), "s")
        self.assertEqual(parsed["event_type"], "network_connection_rejected")
        self.assertEqual(parsed["outcome"], "blocked")
        self.assertEqual(parsed["severity"], "MEDIUM")

    def test_dns_records_keep_query_type_without_packet_payloads(self) -> None:
        parsed = parse_zeek_record(self.record("dns", query="status.example.test", qtype_name="A"), "s")
        self.assertEqual(parsed["event_type"], "dns_observation")
        self.assertEqual(parsed["attributes"]["query"], "status.example.test")
        self.assertEqual(parsed["attributes"]["query_type"], "A")
        self.assertNotIn("packet body", str(parsed))

    def test_http_paths_are_preserved_without_query_secrets(self) -> None:
        parsed = parse_zeek_record(self.record(
            "http", host="portal.example.test", method="GET", uri="/profile?session=private",
            status_code=200), "s")
        self.assertEqual(parsed["event_type"], "web_request")
        self.assertEqual(parsed["outcome"], "success")
        self.assertEqual(parsed["attributes"]["http_path"], "/profile")
        self.assertNotIn("private", str(parsed))

    def test_http_denial_and_server_error_statuses_receive_severity(self) -> None:
        denial = parse_zeek_record(self.record("http", status_code=403), "s")
        server_error = parse_zeek_record(self.record("http", status_code=502), "s")
        self.assertEqual((denial["event_type"], denial["severity"]), ("web_access_denied", "MEDIUM"))
        self.assertEqual((server_error["event_type"], server_error["severity"]), ("web_server_error", "HIGH"))

    def test_notice_and_weird_logs_are_high_signal_sensor_events(self) -> None:
        notice = parse_zeek_record(self.record("notice", note="Scan::Port_Scan", msg="Synthetic notice"), "s")
        weird = parse_zeek_record(self.record("weird", name="bad_TCP_checksum", msg="Synthetic anomaly"), "s")
        self.assertEqual((notice["event_type"], notice["severity"]), ("network_notice", "HIGH"))
        self.assertEqual(notice["attributes"]["notice"], "Scan::Port_Scan")
        self.assertEqual((weird["event_type"], weird["severity"]), ("network_anomaly", "MEDIUM"))
        self.assertEqual(weird["attributes"]["weird_name"], "bad_TCP_checksum")

    def test_tls_and_file_logs_are_mapped_to_distinct_categories(self) -> None:
        tls = parse_zeek_record(self.record("ssl", server_name="portal.example.test"), "s")
        file_event = parse_zeek_record(self.record("files", mime_type="application/octet-stream"), "s")
        self.assertEqual(tls["event_type"], "tls_observation")
        self.assertEqual(file_event["event_type"], "network_file_observation")

    def test_epoch_timestamp_is_converted_to_utc_with_microseconds(self) -> None:
        parsed = parse_zeek_record(self.record(ts="1796895000.123456"), "s")
        self.assertEqual(parsed["occurred_at"], "2026-12-10T09:30:00+00:00")

    def test_ipv6_endpoints_are_canonicalized(self) -> None:
        parsed = parse_zeek_record(self.record(
            **{"id.orig_h": "2001:0db8::40", "id.resp_h": "2001:db8::50"}), "s")
        self.assertEqual(parsed["source_ip"], "2001:db8::40")
        self.assertEqual(parsed["destination_ip"], "2001:db8::50")

    def test_optional_unset_endpoints_are_not_invented(self) -> None:
        parsed = parse_zeek_record(self.record("notice", **{"id.orig_h": "-", "id.resp_h": None}), "s")
        self.assertIsNone(parsed["source_ip"])
        self.assertIsNone(parsed["destination_ip"])

    def test_timestamp_range_and_non_finite_values_are_rejected(self) -> None:
        for value in (True, float("nan"), float("inf"), "not-a-time", 1):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                parse_zeek_record(self.record(ts=value), "s")

    def test_invalid_addresses_ports_and_counters_are_rejected(self) -> None:
        invalid = (
            self.record(**{"id.orig_h": "192.0.2.999"}),
            self.record(**{"id.orig_p": 65536}),
            self.record(resp_bytes=-1),
            self.record(orig_pkts=True),
        )
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_zeek_record(record, "s")

    def test_negative_or_unbounded_durations_are_rejected(self) -> None:
        for duration in (-1, 31_536_001, float("nan"), "0.5"):
            with self.subTest(duration=duration), self.assertRaises(ValidationError):
                parse_zeek_record(self.record(duration=duration), "s")

    def test_http_methods_query_names_and_message_lengths_are_bounded(self) -> None:
        invalid = (
            self.record("http", method="G" * 17),
            self.record("dns", query="d" * 254),
            self.record("notice", msg="m" * 513),
        )
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_zeek_record(record, "s")

    def test_unsupported_path_and_nested_json_depth_are_rejected(self) -> None:
        self.assertFalse(is_zeek_record(self.record("unknown")))
        with self.assertRaises(ValidationError):
            parse_zeek_record(self.record("unknown"), "s")
        nested: object = "leaf"
        for _ in range(12):
            nested = {"child": nested}
        with self.assertRaises(ValidationError):
            parse_zeek_record(self.record(custom=nested), "s")

    def test_unselected_user_agent_and_raw_payload_fields_are_not_retained(self) -> None:
        parsed = parse_zeek_record(self.record("http", user_agent="secret-agent", response_body="private"), "s")
        self.assertNotIn("secret-agent", str(parsed))
        self.assertNotIn("response_body", str(parsed))


if __name__ == "__main__":
    unittest.main()
