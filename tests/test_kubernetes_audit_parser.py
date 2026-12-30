"""Kubernetes audit event parsing and safe storage guarantees."""

from __future__ import annotations

import unittest

from sentinel_soc.kubernetes_audit import is_kubernetes_audit_event, parse_kubernetes_audit
from sentinel_soc.parsers import parse_connector_record
from sentinel_soc.validation import ValidationError


class KubernetesAuditParserTests(unittest.TestCase):
    def event(self, verb: str = "get", resource: str = "pods", **overrides: object) -> dict[str, object]:
        record: dict[str, object] = {
            "kind": "Event",
            "apiVersion": "audit.k8s.io/v1",
            "level": "Metadata",
            "auditID": "audit-synthetic-01",
            "stage": "ResponseComplete",
            "stageTimestamp": "2026-12-10T09:30:00Z",
            "verb": verb,
            "user": {"username": "system:serviceaccount:ops:reviewer", "groups": ["system:authenticated"]},
            "sourceIPs": ["203.0.113.8"],
            "objectRef": {"resource": resource, "namespace": "production", "name": "api-7", "apiGroup": "apps"},
            "requestURI": "/apis/apps/v1/namespaces/production/deployments/api-7?watch=false",
            "responseStatus": {"code": 200, "reason": "OK"},
            "annotations": {"authorization.k8s.io/decision": "allow"},
        }
        record.update(overrides)
        return record

    def test_discriminator_and_generic_parser_detect_kubernetes_events(self) -> None:
        record = self.event()
        self.assertTrue(is_kubernetes_audit_event(record))
        parsed = parse_connector_record(record, "cluster-source")
        self.assertEqual(parsed.source_id, "cluster-source")
        self.assertEqual(parsed.event_type, "kube_api_event")
        self.assertEqual(parsed.actor, "system:serviceaccount:ops:reviewer")
        self.assertEqual(parsed.source_ip, "203.0.113.8")

    def test_role_binding_changes_are_high_severity_privilege_events(self) -> None:
        for verb in ("create", "patch", "update", "delete"):
            with self.subTest(verb=verb):
                parsed = parse_kubernetes_audit(self.event(verb, "rolebindings"), "s")
                self.assertEqual(parsed["event_type"], "privilege_change")
                self.assertEqual(parsed["severity"], "HIGH")
                self.assertEqual(parsed["outcome"], "success")

    def test_secret_reads_and_mutations_are_distinguished(self) -> None:
        read = parse_kubernetes_audit(self.event("get", "secrets"), "s")
        write = parse_kubernetes_audit(self.event("patch", "secrets"), "s")
        self.assertEqual(read["event_type"], "kube_sensitive_access")
        self.assertEqual(read["severity"], "MEDIUM")
        self.assertEqual(write["event_type"], "kube_sensitive_resource_change")
        self.assertEqual(write["severity"], "HIGH")

    def test_denials_take_precedence_over_sensitive_resource_classification(self) -> None:
        denied = self.event("get", "secrets", responseStatus={"code": 403, "reason": "Forbidden"})
        parsed = parse_kubernetes_audit(denied, "s")
        self.assertEqual(parsed["event_type"], "kube_api_denied")
        self.assertEqual(parsed["outcome"], "failure")
        self.assertEqual(parsed["severity"], "HIGH")

    def test_server_errors_and_client_errors_receive_separate_severity(self) -> None:
        bad_request = parse_kubernetes_audit(
            self.event("list", responseStatus={"code": 429, "reason": "TooManyRequests"}), "s"
        )
        server_error = parse_kubernetes_audit(
            self.event("list", responseStatus={"code": 503, "reason": "Unavailable"}), "s"
        )
        self.assertEqual((bad_request["event_type"], bad_request["severity"]), ("kube_api_error", "MEDIUM"))
        self.assertEqual((server_error["event_type"], server_error["severity"]), ("kube_api_error", "HIGH"))

    def test_exec_attach_and_portforward_are_remote_session_events(self) -> None:
        for subresource in ("exec", "attach", "portforward"):
            record = self.event("create", "pods", objectRef={"resource": "pods", "subresource": subresource})
            parsed = parse_kubernetes_audit(record, "s")
            self.assertEqual(parsed["event_type"], "kube_remote_session")
            self.assertEqual(parsed["severity"], "HIGH")

    def test_request_uri_query_and_host_are_never_retained(self) -> None:
        record = self.event(requestURI="https://apiserver.internal/api/v1/secrets?token=private-value")
        parsed = parse_kubernetes_audit(record, "s")
        uri = parsed["attributes"]["request_uri"]
        self.assertEqual(uri, "/api/v1/secrets")
        self.assertNotIn("private-value", str(parsed))
        self.assertNotIn("apiserver.internal", str(parsed))

    def test_request_and_response_bodies_are_not_copied_to_normalized_output(self) -> None:
        record = self.event(
            requestObject={"data": {"token": "synthetic-secret"}},
            responseObject={"data": {"credential": "never-retain"}},
        )
        parsed = parse_kubernetes_audit(record, "s")
        rendered = str(parsed)
        self.assertNotIn("requestObject", rendered)
        self.assertNotIn("responseObject", rendered)
        self.assertNotIn("synthetic-secret", rendered)
        self.assertNotIn("never-retain", rendered)

    def test_multiple_source_ips_are_counted_and_first_valid_ip_is_selected(self) -> None:
        record = self.event(sourceIPs=["203.0.113.8", "2001:db8::2"])
        parsed = parse_kubernetes_audit(record, "s")
        self.assertEqual(parsed["source_ip"], "203.0.113.8")
        self.assertEqual(parsed["attributes"]["source_ip_count"], 2)

    def test_ipv6_sources_are_canonicalized(self) -> None:
        parsed = parse_kubernetes_audit(self.event(sourceIPs=["2001:0db8::2"]), "s")
        self.assertEqual(parsed["source_ip"], "2001:db8::2")

    def test_unknown_stage_response_code_and_object_fields_are_retained_safely(self) -> None:
        record = self.event(
            stage="RequestReceived", responseStatus={"code": 202, "reason": "Accepted"},
            objectRef={"resource": "deployments", "name": "worker", "namespace": "ops", "apiVersion": "v1"},
        )
        parsed = parse_kubernetes_audit(record, "s")
        self.assertEqual(parsed["attributes"]["stage"], "RequestReceived")
        self.assertEqual(parsed["attributes"]["response_code"], 202)
        self.assertEqual(parsed["attributes"]["object_name"], "worker")
        self.assertEqual(parsed["attributes"]["object_api_version"], "v1")

    def test_missing_response_status_keeps_outcome_unknown(self) -> None:
        record = self.event()
        record.pop("responseStatus")
        parsed = parse_kubernetes_audit(record, "s")
        self.assertEqual(parsed["outcome"], "unknown")

    def test_malformed_schema_user_and_timestamp_are_rejected(self) -> None:
        invalid = (
            self.event(apiVersion="audit.k8s.io/v1gamma1"),
            self.event(user="system:admin"),
            self.event(stageTimestamp="2026-12-10T09:30:00"),
            self.event(kind="List"),
        )
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_kubernetes_audit(record, "s")

    def test_invalid_response_codes_and_resource_references_are_rejected(self) -> None:
        invalid = (
            self.event(responseStatus={"code": True}),
            self.event(responseStatus={"code": 99}),
            self.event(objectRef=[]),
            self.event(annotations=[]),
        )
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_kubernetes_audit(record, "s")

    def test_source_ip_count_and_group_lists_are_bounded(self) -> None:
        with self.assertRaises(ValidationError):
            parse_kubernetes_audit(self.event(sourceIPs=["1.1.1.1"] * 17), "s")
        with self.assertRaises(ValidationError):
            parse_kubernetes_audit(self.event(user={"username": "alice", "groups": ["g"] * 33}), "s")

    def test_source_ip_entries_must_be_valid_ip_addresses(self) -> None:
        with self.assertRaises(ValidationError):
            parse_kubernetes_audit(self.event(sourceIPs=["api-server.internal"]), "s")
        with self.assertRaises(ValidationError):
            parse_kubernetes_audit(self.event(sourceIPs=["203.0.113.8", "2001:db8:::bad"]), "s")

    def test_uri_without_path_is_normalized_and_annotations_remain_available(self) -> None:
        record = self.event(requestURI="https://api.example.test", annotations={"authorization": "allow"})
        parsed = parse_kubernetes_audit(record, "s")
        self.assertEqual(parsed["attributes"]["request_uri"], "/")
        self.assertEqual(parsed["attributes"]["annotations"]["authorization"], "allow")


if __name__ == "__main__":
    unittest.main()
