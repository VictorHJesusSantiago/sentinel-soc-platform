"""Google Cloud Audit Logs normalization and safe-field tests."""

from __future__ import annotations

import unittest

from sentinel_soc.gcp_audit import is_gcp_audit_record, parse_gcp_audit_record
from sentinel_soc.parsers import parse_connector_record
from sentinel_soc.validation import ValidationError


class GcpAuditParserTests(unittest.TestCase):
    def record(self, method: str = "google.compute.v1.Instances.get", **overrides: object) -> dict[str, object]:
        value: dict[str, object] = {
            "timestamp": "2026-12-10T11:45:00Z",
            "logName": "projects/synthetic/logs/cloudaudit.googleapis.com%2Factivity",
            "insertId": "gcp-synthetic-event-100",
            "severity": "INFO",
            "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "serviceName": "compute.googleapis.com",
                "methodName": method,
                "authenticationInfo": {"principalEmail": "operator@example.test"},
                "requestMetadata": {"callerIp": "192.0.2.88"},
                "status": {"code": 0},
                "authorizationInfo": [{"permission": "compute.instances.get", "granted": True}],
                "request": {"password": "synthetic-private"},
                "response": {"sessionToken": "never-retain"},
            },
            "resource": {"type": "gce_instance", "labels": {
                "project_id": "synthetic-project", "zone": "us-central1-a", "secret_label": "omit",
            }},
            "operation": {"id": "operation-synthetic-1", "producer": "omitted"},
        }
        value.update(overrides)
        return value

    def test_discriminator_and_generic_parser_route_cloud_audit_records(self) -> None:
        record = self.record()
        self.assertTrue(is_gcp_audit_record(record))
        parsed = parse_connector_record(record, "gcp-source")
        self.assertEqual(parsed.source_id, "gcp-source")
        self.assertEqual(parsed.event_type, "gcp_audit_event")
        self.assertEqual(parsed.actor, "[REDACTED_EMAIL]")
        self.assertEqual(parsed.source_ip, "192.0.2.88")
        self.assertEqual(parsed.outcome, "success")

    def test_iam_policy_changes_are_high_severity_privilege_events(self) -> None:
        parsed = parse_gcp_audit_record(self.record("google.iam.admin.v1.SetIamPolicy"), "s")
        self.assertEqual(parsed["event_type"], "gcp_policy_change")
        self.assertEqual(parsed["severity"], "HIGH")
        self.assertEqual(parsed["outcome"], "success")

    def test_permission_denied_statuses_are_high_severity(self) -> None:
        payload = dict(self.record()["protoPayload"])
        payload["status"] = {"code": 7, "message": "PERMISSION_DENIED"}
        parsed = parse_gcp_audit_record(self.record(protoPayload=payload), "s")
        self.assertEqual(parsed["event_type"], "gcp_policy_denied")
        self.assertEqual(parsed["severity"], "HIGH")
        self.assertEqual(parsed["outcome"], "failure")

    def test_other_rpc_errors_and_logging_control_changes_are_separated(self) -> None:
        payload = dict(self.record()["protoPayload"])
        payload["status"] = {"code": 13, "message": "INTERNAL"}
        failed = parse_gcp_audit_record(self.record(protoPayload=payload), "s")
        logging = parse_gcp_audit_record(self.record("google.logging.v2.ConfigServiceV2.UpdateSink"), "s")
        self.assertEqual((failed["event_type"], failed["severity"]), ("gcp_api_error", "MEDIUM"))
        self.assertEqual(logging["event_type"], "gcp_logging_control_change")
        self.assertEqual(logging["severity"], "HIGH")

    def test_resource_deletes_are_visible_even_without_full_resource_names(self) -> None:
        parsed = parse_gcp_audit_record(self.record("google.compute.v1.Instances.Delete"), "s")
        self.assertEqual(parsed["event_type"], "gcp_resource_change")
        self.assertEqual(parsed["outcome"], "success")
        self.assertEqual(parsed["severity"], "MEDIUM")

    def test_resource_labels_are_allowlisted_and_safe_audit_metadata_is_retained(self) -> None:
        parsed = parse_gcp_audit_record(self.record(), "s")
        attrs = parsed["attributes"]
        self.assertEqual(attrs["cloud_provider"], "gcp")
        self.assertEqual(attrs["service_name"], "compute.googleapis.com")
        self.assertEqual(attrs["resource_labels"], {"project_id": "synthetic-project", "zone": "us-central1-a"})
        self.assertEqual(attrs["authorization_decisions"], [
            {"permission": "compute.instances.get", "granted": True}
        ])
        self.assertNotIn("secret_label", str(parsed))

    def test_request_response_and_service_account_key_details_are_not_copied(self) -> None:
        parsed = parse_gcp_audit_record(self.record(), "s")
        rendered = str(parsed)
        self.assertNotIn("synthetic-private", rendered)
        self.assertNotIn("never-retain", rendered)
        self.assertNotIn("requestMetadata", rendered)
        self.assertNotIn("serviceAccountKeyName", rendered)

    def test_caller_ipv6_is_canonicalized_and_internal_labels_remain_labels(self) -> None:
        payload = dict(self.record()["protoPayload"])
        payload["requestMetadata"] = {"callerIp": "2001:0db8::88"}
        ipv6 = parse_gcp_audit_record(self.record(protoPayload=payload), "s")
        payload["requestMetadata"] = {"callerIp": "gce-internal-ip"}
        label = parse_gcp_audit_record(self.record(protoPayload=payload), "s")
        self.assertEqual(ipv6["source_ip"], "2001:db8::88")
        self.assertIsNone(label["source_ip"])
        self.assertEqual(label["attributes"]["caller_address_label"], "gce-internal-ip")

    def test_malformed_numeric_caller_addresses_are_rejected(self) -> None:
        payload = dict(self.record()["protoPayload"])
        payload["requestMetadata"] = {"callerIp": "192.0.2.999"}
        with self.assertRaises(ValidationError):
            parse_gcp_audit_record(self.record(protoPayload=payload), "s")

    def test_status_codes_and_authorization_decisions_are_strict(self) -> None:
        invalid = []
        for code in (True, 17, -1):
            payload = dict(self.record()["protoPayload"])
            payload["status"] = {"code": code}
            invalid.append(self.record(protoPayload=payload))
        payload = dict(self.record()["protoPayload"])
        payload["authorizationInfo"] = [{"permission": "iam.set", "granted": "true"}]
        invalid.append(self.record(protoPayload=payload))
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_gcp_audit_record(record, "s")

    def test_required_fields_and_timestamp_are_checked(self) -> None:
        missing_service = dict(self.record()["protoPayload"])
        missing_service.pop("serviceName")
        invalid = (self.record(timestamp="yesterday"), self.record(protoPayload=missing_service),
                   self.record(protoPayload=[]), self.record(resource=[]))
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_gcp_audit_record(record, "s")

    def test_log_severity_maps_to_platform_severity_for_unclassified_operations(self) -> None:
        cases = (("EMERGENCY", "CRITICAL"), ("ERROR", "HIGH"), ("WARNING", "MEDIUM"),
                 ("NOTICE", "LOW"), ("DEFAULT", "INFO"))
        for level, expected in cases:
            with self.subTest(level=level):
                parsed = parse_gcp_audit_record(self.record(severity=level), "s")
                self.assertEqual(parsed["severity"], expected)

    def test_nested_json_depth_is_bounded_before_mapping(self) -> None:
        nested: object = "leaf"
        for _ in range(12):
            nested = {"child": nested}
        payload = dict(self.record()["protoPayload"])
        payload["response"] = nested
        with self.assertRaises(ValidationError):
            parse_gcp_audit_record(self.record(protoPayload=payload), "s")


if __name__ == "__main__":
    unittest.main()
