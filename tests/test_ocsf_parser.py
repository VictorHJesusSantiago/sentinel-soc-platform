"""OCSF base-event mapping, classification, and validation tests."""

from __future__ import annotations

import unittest

from sentinel_soc.ocsf import is_ocsf_record, parse_ocsf_record
from sentinel_soc.parsers import parse_connector_record
from sentinel_soc.validation import ValidationError


class OcsfParserTests(unittest.TestCase):
    def record(self, class_name: str = "Authentication", **overrides: object) -> dict[str, object]:
        value: dict[str, object] = {
            "class_uid": 3002,
            "class_name": class_name,
            "category_uid": 3,
            "category_name": "Identity & Access Management",
            "activity_id": 1,
            "activity_name": "Logon",
            "type_uid": 300201,
            "time": 1796895000123,
            "severity_id": 4,
            "severity": "High",
            "status_id": 2,
            "status": "Failure",
            "message": "synthetic login authorization=private-value",
            "metadata": {
                "version": "1.5.0",
                "uid": "event-synthetic-ocsf-1",
                "product": {"name": "Synthetic Identity Sensor", "version": "3.1"},
            },
            "actor": {"user": {"name": "operator@example.test", "uid": "user-synthetic-1"}},
            "src_endpoint": {"ip": "192.0.2.55", "port": 50100, "hostname": "client-1"},
            "dst_endpoint": {"ip": "198.51.100.55", "port": 443, "hostname": "identity.example.test"},
            "connection_info": {"protocol_name": "TLS"},
            "raw_data": "synthetic source payload omitted",
            "unmapped": {"secret": "never-retain"},
        }
        value.update(overrides)
        return value

    def test_discriminator_and_shared_parser_normalize_ocsf_authentication_events(self) -> None:
        record = self.record()
        self.assertTrue(is_ocsf_record(record))
        parsed = parse_connector_record(record, "ocsf-source")
        self.assertEqual(parsed.source_id, "ocsf-source")
        self.assertEqual(parsed.event_type, "auth_failure")
        self.assertEqual(parsed.outcome, "failure")
        self.assertEqual(parsed.severity, "HIGH")
        self.assertEqual(parsed.source_ip, "192.0.2.55")
        self.assertEqual(parsed.destination_ip, "198.51.100.55")

    def test_ocsf_severity_ids_map_to_platform_severity(self) -> None:
        cases = ((0, "INFO"), (1, "INFO"), (2, "LOW"), (3, "MEDIUM"),
                 (4, "HIGH"), (5, "CRITICAL"), (6, "CRITICAL"), (99, "INFO"))
        for severity_id, expected in cases:
            with self.subTest(severity_id=severity_id):
                parsed = parse_ocsf_record(self.record(severity_id=severity_id), "s")
                self.assertEqual(parsed["severity"], expected)

    def test_ocsf_status_ids_map_to_success_failure_or_unknown(self) -> None:
        cases = ((0, "unknown"), (1, "success"), (2, "failure"), (99, "unknown"))
        for status_id, expected in cases:
            with self.subTest(status_id=status_id):
                parsed = parse_ocsf_record(self.record(status_id=status_id), "s")
                self.assertEqual(parsed["outcome"], expected)

    def test_classification_maps_findings_malware_and_account_changes(self) -> None:
        finding = parse_ocsf_record(self.record("Detection Finding"), "s")
        malware = parse_ocsf_record(self.record("Malware Activity"), "s")
        account = parse_ocsf_record(self.record("Account Change"), "s")
        self.assertEqual(finding["event_type"], "security_finding")
        self.assertEqual(malware["event_type"], "malware_detected")
        self.assertEqual(account["event_type"], "identity_change")

    def test_class_uid_names_and_derived_type_uid_are_preserved(self) -> None:
        parsed = parse_ocsf_record(self.record(), "s")
        attrs = parsed["attributes"]
        self.assertEqual(attrs["class_uid"], 3002)
        self.assertEqual(attrs["type_uid"], 300201)
        self.assertEqual(attrs["category_name"], "Identity & Access Management")
        self.assertEqual(attrs["activity_name"], "Logon")

    def test_time_in_epoch_milliseconds_is_converted_to_utc(self) -> None:
        parsed = parse_ocsf_record(self.record(), "s")
        self.assertEqual(parsed["occurred_at"], "2026-12-10T09:30:00+00:00")

    def test_metadata_product_and_event_identifier_are_mapped(self) -> None:
        parsed = parse_ocsf_record(self.record(), "s")
        attrs = parsed["attributes"]
        self.assertEqual(attrs["schema_version"], "1.5.0")
        self.assertEqual(attrs["product_name"], "Synthetic Identity Sensor")
        self.assertEqual(attrs["product_version"], "3.1")
        self.assertEqual(attrs["event_uid"], "event-synthetic-ocsf-1")

    def test_endpoint_ports_and_protocol_are_kept_in_bounded_attributes(self) -> None:
        parsed = parse_ocsf_record(self.record(), "s")
        attrs = parsed["attributes"]
        self.assertEqual(attrs["source_port"], 50100)
        self.assertEqual(attrs["destination_port"], 443)
        self.assertEqual(attrs["protocol"], "TLS")

    def test_email_actor_and_sensitive_message_values_are_redacted(self) -> None:
        parsed = parse_connector_record(self.record(), "s")
        rendered = str(parsed.as_dict())
        self.assertEqual(parsed.actor, "[REDACTED_EMAIL]")
        self.assertNotIn("private-value", rendered)
        self.assertNotIn("never-retain", rendered)
        self.assertNotIn("synthetic source payload omitted", rendered)

    def test_endpoint_hostnames_are_retained_as_labels_not_ip_addresses(self) -> None:
        parsed = parse_ocsf_record(self.record(
            src_endpoint={"hostname": "client-7.internal"},
            dst_endpoint={"address": "api.example.test"}), "s")
        self.assertIsNone(parsed["source_ip"])
        self.assertIsNone(parsed["destination_ip"])
        self.assertEqual(parsed["attributes"]["source_address_label"], "client-7.internal")
        self.assertEqual(parsed["attributes"]["destination_address_label"], "api.example.test")

    def test_ipv6_endpoints_are_canonicalized(self) -> None:
        parsed = parse_ocsf_record(self.record(
            src_endpoint={"ip": "2001:0db8::55"}, dst_endpoint={"ip": "2001:db8::56"}), "s")
        self.assertEqual(parsed["source_ip"], "2001:db8::55")
        self.assertEqual(parsed["destination_ip"], "2001:db8::56")

    def test_malformed_numeric_endpoint_addresses_are_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            parse_ocsf_record(self.record(src_endpoint={"ip": "192.0.2.999"}), "s")

    def test_classification_uids_and_epoch_ranges_are_validated(self) -> None:
        invalid = (
            self.record(class_uid=True), self.record(category_uid=-1), self.record(activity_id=2**31),
            self.record(type_uid=300202), self.record(time=946684799999),
            self.record(severity_id=100), self.record(status_id=True),
        )
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_ocsf_record(record, "s")

    def test_required_metadata_and_embedded_objects_are_validated(self) -> None:
        invalid = (
            self.record(metadata=[]),
            self.record(metadata={"version": "1.5.0"}),
            self.record(actor="not-an-object"),
            self.record(src_endpoint=[]),
            self.record(connection_info=[]),
        )
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_ocsf_record(record, "s")

    def test_ports_and_display_fields_are_length_bounded(self) -> None:
        invalid = (
            self.record(src_endpoint={"port": 65_536}),
            self.record(dst_endpoint={"port": -1}),
            self.record(class_name="C" * 129),
            self.record(message="M" * 1_025),
        )
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_ocsf_record(record, "s")

    def test_unclassified_event_names_are_normalized_to_a_safe_type(self) -> None:
        parsed = parse_ocsf_record(self.record("Network Activity"), "s")
        self.assertEqual(parsed["event_type"], "ocsf_network_activity")
        self.assertEqual(parsed["attributes"]["class_name"], "Network Activity")

    def test_nested_json_depth_is_bounded_before_attribute_selection(self) -> None:
        nested: object = "leaf"
        for _ in range(12):
            nested = {"child": nested}
        with self.assertRaises(ValidationError):
            parse_ocsf_record(self.record(unmapped=nested), "s")


if __name__ == "__main__":
    unittest.main()
