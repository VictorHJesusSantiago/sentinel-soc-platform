"""OpenTelemetry Logs record mapping and bounded attribute validation."""

from __future__ import annotations

import unittest

from sentinel_soc.opentelemetry import is_opentelemetry_record, parse_opentelemetry_record
from sentinel_soc.parsers import parse_connector_record
from sentinel_soc.validation import ValidationError


class OpenTelemetryParserTests(unittest.TestCase):
    def record(self, **overrides: object) -> dict[str, object]:
        value: dict[str, object] = {
            "timeUnixNano": "1796895000123456000",
            "observedTimeUnixNano": "1796895001123456000",
            "severityNumber": 9,
            "severityText": "INFO",
            "eventName": "service.request",
            "body": {"stringValue": "synthetic request completed"},
            "resource": {"attributes": [
                {"key": "service.name", "value": {"stringValue": "api-gateway"}},
                {"key": "service.version", "value": {"stringValue": "2.4.1"}},
                {"key": "host.name", "value": {"stringValue": "node-7"}},
                {"key": "cloud.account.id", "value": {"stringValue": "not-retained"}},
            ]},
            "instrumentationScope": {"name": "synthetic.instrumentation", "version": "1.2"},
            "attributes": [
                {"key": "client.address", "value": {"stringValue": "192.0.2.70"}},
                {"key": "user.name", "value": {"stringValue": "synthetic-user"}},
                {"key": "http.request.method", "value": {"stringValue": "GET"}},
                {"key": "http.response.status_code", "value": {"intValue": "200"}},
                {"key": "url.path", "value": {"stringValue": "/health?token=private"}},
                {"key": "event.outcome", "value": {"stringValue": "success"}},
                {"key": "request.secret", "value": {"stringValue": "drop-this"}},
            ],
            "traceId": "0123456789abcdef0123456789abcdef",
            "spanId": "0123456789abcdef",
            "traceFlags": 1,
        }
        value.update(overrides)
        return value

    def test_discriminator_and_common_parser_handle_otlp_log_records(self) -> None:
        record = self.record()
        self.assertTrue(is_opentelemetry_record(record))
        parsed = parse_connector_record(record, "otel-source")
        self.assertEqual(parsed.source_id, "otel-source")
        self.assertEqual(parsed.event_type, "otel_log")
        self.assertEqual(parsed.severity, "INFO")
        self.assertEqual(parsed.source_ip, "192.0.2.70")
        self.assertEqual(parsed.actor, "synthetic-user")

    def test_nanosecond_timestamp_uses_source_time_and_preserves_microseconds(self) -> None:
        parsed = parse_opentelemetry_record(self.record(), "s")
        self.assertEqual(parsed["occurred_at"], "2026-12-10T09:30:00+00:00")

    def test_observed_timestamp_is_used_when_event_timestamp_is_absent(self) -> None:
        record = self.record(timeUnixNano="0")
        parsed = parse_opentelemetry_record(record, "s")
        self.assertEqual(parsed["occurred_at"], "2026-12-10T09:30:01+00:00")

    def test_otlp_severity_number_ranges_map_to_platform_severity(self) -> None:
        cases = ((0, "INFO"), (4, "INFO"), (8, "INFO"), (12, "INFO"), (13, "MEDIUM"),
                 (16, "MEDIUM"), (17, "HIGH"), (20, "HIGH"), (21, "CRITICAL"), (24, "CRITICAL"))
        for value, expected in cases:
            with self.subTest(severity_number=value):
                parsed = parse_opentelemetry_record(self.record(severityNumber=value), "s")
                self.assertEqual(parsed["severity"], expected)

    def test_severity_text_is_used_when_number_is_missing(self) -> None:
        for level, expected in (("DEBUG", "LOW"), ("WARNING", "MEDIUM"), ("ERROR", "HIGH"),
                                ("FATAL", "CRITICAL"), ("NOTICE", "INFO")):
            with self.subTest(level=level):
                parsed = parse_opentelemetry_record(
                    self.record(severityNumber=None, severityText=level), "s"
                )
                self.assertEqual(parsed["severity"], expected)

    def test_authentication_events_map_success_and_failure_outcomes(self) -> None:
        success = parse_opentelemetry_record(self.record(
            eventName="user.login", attributes=[{"key": "auth.result", "value": {"stringValue": "success"}}]), "s")
        failure = parse_opentelemetry_record(self.record(
            eventName="user.login", severityNumber=13,
            attributes=[{"key": "auth.result", "value": {"stringValue": "failure"}}]), "s")
        self.assertEqual((success["event_type"], success["outcome"]), ("auth_success", "success"))
        self.assertEqual((failure["event_type"], failure["outcome"]), ("auth_failure", "failure"))
        self.assertEqual(failure["severity"], "MEDIUM")

    def test_http_denials_and_service_errors_are_classified(self) -> None:
        denied = parse_opentelemetry_record(self.record(attributes=[
            {"key": "http.response.status_code", "value": {"intValue": 403}}]), "s")
        failed = parse_opentelemetry_record(self.record(severityNumber=9, attributes=[
            {"key": "http.response.status_code", "value": {"intValue": 503}}]), "s")
        self.assertEqual((denied["event_type"], denied["outcome"], denied["severity"]),
                         ("web_access_denied", "failure", "MEDIUM"))
        self.assertEqual((failed["event_type"], failed["outcome"], failed["severity"]),
                         ("web_server_error", "failure", "HIGH"))

    def test_error_severity_without_http_status_becomes_application_error(self) -> None:
        parsed = parse_opentelemetry_record(self.record(severityNumber=17, attributes=[]), "s")
        self.assertEqual(parsed["event_type"], "application_error")
        self.assertEqual(parsed["outcome"], "failure")

    def test_resource_scope_and_whitelisted_event_attributes_are_preserved(self) -> None:
        parsed = parse_opentelemetry_record(self.record(), "s")
        attrs = parsed["attributes"]
        self.assertEqual(attrs["service_name"], "api-gateway")
        self.assertEqual(attrs["host_name"], "node-7")
        self.assertEqual(attrs["instrumentation_scope"], {"name": "synthetic.instrumentation", "version": "1.2"})
        self.assertEqual(attrs["event_attributes"]["http.request.method"], "GET")
        self.assertNotIn("request.secret", str(parsed))
        self.assertNotIn("not-retained", str(parsed))

    def test_sensitive_body_text_and_url_query_are_redacted_in_normalized_events(self) -> None:
        parsed = parse_connector_record(self.record(
            body={"stringValue": "authorization=synthetic-private"}), "s")
        rendered = str(parsed.as_dict())
        self.assertNotIn("synthetic-private", rendered)
        self.assertEqual(parsed.normalized["attributes"]["url_path"], "/health")
        self.assertNotIn("token=private", rendered)

    def test_structured_body_is_summarized_instead_of_copying_arbitrary_payloads(self) -> None:
        parsed = parse_opentelemetry_record(self.record(
            body={"kvlistValue": {"values": [
                {"key": "message", "value": {"stringValue": "private structured payload"}}
            ]}}), "s")
        self.assertEqual(parsed["attributes"]["body"], "[structured body omitted]")
        self.assertNotIn("private structured payload", str(parsed))

    def test_trace_and_span_identifiers_are_validated_and_lowercased(self) -> None:
        parsed = parse_opentelemetry_record(self.record(
            traceId="ABCDEF0123456789ABCDEF0123456789", spanId="ABCDEF0123456789"), "s")
        self.assertEqual(parsed["attributes"]["trace_id"], "abcdef0123456789abcdef0123456789")
        self.assertEqual(parsed["attributes"]["span_id"], "abcdef0123456789")
        for field, bad in (("traceId", "short"), ("spanId", "zzzzzzzzzzzzzzzz")):
            with self.subTest(field=field), self.assertRaises(ValidationError):
                parse_opentelemetry_record(self.record(**{field: bad}), "s")

    def test_non_ip_client_addresses_are_labels_and_malformed_numeric_addresses_fail(self) -> None:
        domain = parse_opentelemetry_record(self.record(attributes=[
            {"key": "client.address", "value": {"stringValue": "client.example.test"}}]), "s")
        self.assertIsNone(domain["source_ip"])
        self.assertEqual(domain["attributes"]["source_address_label"], "client.example.test")
        with self.assertRaises(ValidationError):
            parse_opentelemetry_record(self.record(attributes=[
                {"key": "client.address", "value": {"stringValue": "192.0.2.999"}}]), "s")

    def test_bad_timestamp_severity_and_trace_flags_are_rejected(self) -> None:
        invalid = (
            self.record(timeUnixNano="yesterday"),
            self.record(timeUnixNano="946684799000000000"),
            self.record(timeUnixNano=1796895000.0),
            self.record(severityNumber=25),
            self.record(traceFlags=256),
        )
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_opentelemetry_record(record, "s")

    def test_attribute_lists_and_duplicate_selected_keys_are_bounded(self) -> None:
        too_many = [{"key": f"unknown.{index}", "value": {"stringValue": "x"}} for index in range(129)]
        duplicate = [
            {"key": "user.name", "value": {"stringValue": "one"}},
            {"key": "user.name", "value": {"stringValue": "two"}},
        ]
        for attrs in (too_many, duplicate):
            with self.subTest(length=len(attrs)), self.assertRaises(ValidationError):
                parse_opentelemetry_record(self.record(attributes=attrs), "s")

    def test_invalid_any_value_shapes_and_http_ranges_are_rejected(self) -> None:
        invalid = (
            self.record(attributes=[{"key": "user.name", "value": {"intValue": "1"}}]),
            self.record(attributes=[{"key": "http.response.status_code", "value": {"intValue": 99}}]),
            self.record(body={"unexpected": "value"}),
            self.record(resource=[]),
        )
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_opentelemetry_record(record, "s")

    def test_nested_json_depth_is_checked_before_mapping(self) -> None:
        nested: object = "leaf"
        for _ in range(12):
            nested = {"child": nested}
        with self.assertRaises(ValidationError):
            parse_opentelemetry_record(self.record(body=nested), "s")


if __name__ == "__main__":
    unittest.main()
