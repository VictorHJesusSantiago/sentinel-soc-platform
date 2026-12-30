"""Azure Activity Log normalization and redaction behavior tests."""

from __future__ import annotations

import unittest

from sentinel_soc.azure_activity import is_azure_activity_record, parse_azure_activity_record
from sentinel_soc.parsers import parse_connector_record
from sentinel_soc.validation import ValidationError


class AzureActivityParserTests(unittest.TestCase):
    def record(self, operation: str = "Microsoft.Compute/virtualMachines/read", **overrides: object) -> dict[str, object]:
        value: dict[str, object] = {
            "eventTimestamp": "2026-12-10T12:15:00.000Z",
            "submissionTimestamp": "2026-12-10T12:15:02.000Z",
            "eventDataId": "azure-event-synthetic-77",
            "eventName": {"value": "End request", "localizedValue": "End request"},
            "category": {"value": "Administrative", "localizedValue": "Administrative"},
            "caller": "operator@example.test",
            "callerIpAddress": "198.51.100.77",
            "level": "Informational",
            "operationName": {"value": operation, "localizedValue": operation},
            "operationId": "azure-operation-synthetic",
            "correlationId": "correlation-synthetic-1",
            "resourceId": "/subscriptions/synthetic/resourceGroups/demo/providers/Microsoft.Compute/virtualMachines/vm1",
            "resourceGroupName": "demo",
            "resourceProviderName": {"value": "Microsoft.Compute"},
            "resourceType": {"value": "Microsoft.Compute/virtualMachines"},
            "status": {"value": "Succeeded", "localizedValue": "Succeeded"},
            "subStatus": {"value": "OK (HTTP Status Code: 200)"},
            "subscriptionId": "subscription-synthetic-1",
            "authorization": {"action": "Microsoft.Compute/virtualMachines/read", "scope": "/subscriptions/private"},
            "claims": {"token": "synthetic-private-token"},
            "httpRequest": {"clientIpAddress": "203.0.113.77", "method": "GET", "uri": "/private?token=secret"},
            "properties": {"requestbody": "never-retain", "responseBody": "sensitive-response"},
        }
        value.update(overrides)
        return value

    def test_discriminator_and_common_parser_normalize_activity_records(self) -> None:
        record = self.record()
        self.assertTrue(is_azure_activity_record(record))
        parsed = parse_connector_record(record, "azure-source")
        self.assertEqual(parsed.source_id, "azure-source")
        self.assertEqual(parsed.event_type, "azure_activity_event")
        self.assertEqual(parsed.actor, "[REDACTED_EMAIL]")
        self.assertEqual(parsed.source_ip, "198.51.100.77")
        self.assertEqual(parsed.outcome, "success")

    def test_role_assignment_changes_are_high_severity(self) -> None:
        operation = "Microsoft.Authorization/roleAssignments/write"
        parsed = parse_azure_activity_record(self.record(
            operation, authorization={"action": operation}, category={"value": "Administrative"}), "s")
        self.assertEqual(parsed["event_type"], "azure_privilege_change")
        self.assertEqual(parsed["severity"], "HIGH")
        self.assertEqual(parsed["outcome"], "success")

    def test_failed_role_assignment_is_not_reported_as_success(self) -> None:
        operation = "Microsoft.Authorization/roleAssignments/write"
        parsed = parse_azure_activity_record(self.record(
            operation, authorization={"action": operation}, status={"value": "Failed"}), "s")
        self.assertEqual(parsed["event_type"], "azure_privilege_change")
        self.assertEqual(parsed["severity"], "HIGH")
        self.assertEqual(parsed["outcome"], "failure")

    def test_in_progress_privilege_changes_keep_an_unknown_outcome(self) -> None:
        operation = "Microsoft.Authorization/roleAssignments/write"
        parsed = parse_azure_activity_record(self.record(
            operation, authorization={"action": operation}, status={"value": "Started"}), "s")
        self.assertEqual(parsed["event_type"], "azure_privilege_change")
        self.assertEqual(parsed["outcome"], "unknown")

    def test_successful_resource_changes_are_medium_severity(self) -> None:
        parsed = parse_azure_activity_record(self.record(
            "Microsoft.Network/networkSecurityGroups/write"), "s")
        self.assertEqual(parsed["event_type"], "azure_resource_change")
        self.assertEqual(parsed["outcome"], "success")
        self.assertEqual(parsed["severity"], "MEDIUM")

    def test_failed_operations_and_http_substatus_codes_are_classified(self) -> None:
        denied = parse_azure_activity_record(self.record(
            status={"value": "Failed"}, subStatus={"value": "Forbidden (HTTP Status Code: 403)"}), "s")
        error = parse_azure_activity_record(self.record(
            status={"value": "Failed"}, subStatus={"value": "Internal Server Error (HTTP Status Code: 500)"},
            level="Error"), "s")
        self.assertEqual((denied["event_type"], denied["severity"]), ("azure_operation_error", "HIGH"))
        self.assertEqual(denied["attributes"]["status_code"], 403)
        self.assertEqual(error["severity"], "HIGH")

    def test_security_categories_follow_provider_severity(self) -> None:
        parsed = parse_azure_activity_record(self.record(
            category={"value": "Security"}, level="Warning", status={"value": "Active"}), "s")
        self.assertEqual(parsed["event_type"], "azure_security_event")
        self.assertEqual(parsed["outcome"], "unknown")
        self.assertEqual(parsed["severity"], "MEDIUM")

    def test_nested_localized_fields_and_operation_metadata_are_mapped(self) -> None:
        parsed = parse_azure_activity_record(self.record(), "s")
        attrs = parsed["attributes"]
        self.assertEqual(attrs["operation_name"], "Microsoft.Compute/virtualMachines/read")
        self.assertEqual(attrs["event_name"], "End request")
        self.assertEqual(attrs["resource_type"], "Microsoft.Compute/virtualMachines")
        self.assertEqual(attrs["resource_provider"], "Microsoft.Compute")
        self.assertEqual(attrs["operation_id"], "azure-operation-synthetic")
        self.assertEqual(attrs["correlation_id"], "correlation-synthetic-1")

    def test_request_claim_scope_and_resource_ids_are_not_retained(self) -> None:
        parsed = parse_azure_activity_record(self.record(), "s")
        rendered = str(parsed)
        self.assertNotIn("synthetic-private-token", rendered)
        self.assertNotIn("never-retain", rendered)
        self.assertNotIn("sensitive-response", rendered)
        self.assertNotIn("/subscriptions/private", rendered)
        self.assertNotIn("resourceId", rendered)

    def test_caller_ip_fallback_uses_only_client_address_from_request_metadata(self) -> None:
        record = self.record(callerIpAddress=None)
        parsed = parse_azure_activity_record(record, "s")
        self.assertEqual(parsed["source_ip"], "203.0.113.77")
        self.assertNotIn("/private", str(parsed))
        self.assertNotIn("token=secret", str(parsed))

    def test_ipv6_and_dns_caller_labels_are_handled_without_false_ip_values(self) -> None:
        ipv6 = parse_azure_activity_record(self.record(callerIpAddress="2001:0db8::77"), "s")
        domain = parse_azure_activity_record(self.record(callerIpAddress="agent.internal"), "s")
        self.assertEqual(ipv6["source_ip"], "2001:db8::77")
        self.assertIsNone(domain["source_ip"])
        self.assertEqual(domain["attributes"]["caller_address_label"], "agent.internal")

    def test_malformed_numeric_addresses_fail_closed(self) -> None:
        with self.assertRaises(ValidationError):
            parse_azure_activity_record(self.record(callerIpAddress="198.51.100.999"), "s")

    def test_timestamp_operation_status_and_object_shapes_are_checked(self) -> None:
        invalid = (
            self.record(eventTimestamp="not-a-date"),
            self.record(operationName={"localizedValue": "Missing canonical value"}),
            self.record(status=[]),
            self.record(httpRequest="malformed"),
            self.record(category=[]),
        )
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_azure_activity_record(record, "s")

    def test_status_code_is_extracted_only_from_a_valid_http_code_range(self) -> None:
        parsed = parse_azure_activity_record(self.record(subStatus={"value": "HTTP Status Code: 403"}), "s")
        invalid = parse_azure_activity_record(self.record(subStatus={"value": "HTTP Status Code: 999"}), "s")
        self.assertEqual(parsed["attributes"]["status_code"], 403)
        self.assertIsNone(invalid["attributes"]["status_code"])

    def test_nested_json_depth_is_bounded(self) -> None:
        nested: object = "leaf"
        for _ in range(12):
            nested = {"child": nested}
        with self.assertRaises(ValidationError):
            parse_azure_activity_record(self.record(custom=nested), "s")


if __name__ == "__main__":
    unittest.main()
