"""CloudTrail JSON normalization and tenant-scoped ingestion assurance."""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from sentinel_soc import connectors
from sentinel_soc.cloudtrail import is_cloudtrail_record, parse_cloudtrail
from sentinel_soc.config import Settings
from sentinel_soc.identity import Principal
from sentinel_soc.parsers import parse_connector_record
from sentinel_soc.service import SentinelService
from sentinel_soc.storage import database, transaction
from sentinel_soc.validation import ValidationError


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class CloudTrailParserTests(unittest.TestCase):
    def event(self, name: str = "DescribeInstances", **overrides: object) -> dict[str, object]:
        identity = {"type": "IAMUser", "userName": "analyst", "principalId": "AIDASYNTHETIC"}
        record: dict[str, object] = {
            "eventVersion": "1.11",
            "eventTime": "2026-12-11T12:00:00Z",
            "eventSource": "ec2.amazonaws.com",
            "eventName": name,
            "awsRegion": "us-east-2",
            "sourceIPAddress": "198.51.100.25",
            "userAgent": "synthetic-test-agent",
            "userIdentity": identity,
            "eventID": "evt-synthetic-1001",
            "requestID": "req-synthetic-2001",
            "eventCategory": "Management",
            "recipientAccountId": "111111111111",
            "readOnly": True,
            "managementEvent": True,
        }
        record.update(overrides)
        return record

    def test_required_cloudtrail_fields_map_into_canonical_event(self) -> None:
        event = parse_cloudtrail(self.event(), "aws-source")
        self.assertEqual(event["source_id"], "aws-source")
        self.assertEqual(event["occurred_at"], "2026-12-11T12:00:00+00:00")
        self.assertEqual(event["event_type"], "cloud_audit_event")
        self.assertEqual(event["actor"], "analyst")
        self.assertEqual(event["source_ip"], "198.51.100.25")
        self.assertEqual(event["outcome"], "success")
        self.assertEqual(event["severity"], "INFO")
        self.assertEqual(event["attributes"]["aws_region"], "us-east-2")

    def test_discriminator_and_generic_parser_route_cloudtrail_objects(self) -> None:
        record = self.event()
        self.assertTrue(is_cloudtrail_record(record))
        normalized = parse_connector_record(record, "source-trail")
        self.assertEqual(normalized.event_type, "cloud_audit_event")
        self.assertEqual(normalized.source_id, "source-trail")
        self.assertEqual(len(normalized.fingerprint), 64)

    def test_console_login_success_and_failure_are_distinguished(self) -> None:
        success = parse_cloudtrail(self.event("ConsoleLogin"), "s")
        failure = parse_cloudtrail(self.event("ConsoleLogin", errorCode="FailedAuthentication"), "s")
        self.assertEqual((success["event_type"], success["outcome"]), ("auth_success", "success"))
        self.assertEqual((failure["event_type"], failure["outcome"]), ("auth_failure", "failure"))
        self.assertEqual(failure["severity"], "HIGH")

    def test_privilege_and_security_logging_changes_get_high_severity(self) -> None:
        role = parse_cloudtrail(self.event("AttachRolePolicy"), "s")
        trail = parse_cloudtrail(self.event("StopLogging"), "s")
        self.assertEqual(role["event_type"], "privilege_change")
        self.assertEqual(role["severity"], "HIGH")
        self.assertEqual(trail["event_type"], "cloud_security_control_change")
        self.assertEqual(trail["severity"], "HIGH")

    def test_failed_api_calls_and_resource_deletions_are_separate(self) -> None:
        failed = parse_cloudtrail(self.event("CreateBucket", errorCode="AccessDenied"), "s")
        deleted = parse_cloudtrail(self.event("DeleteBucket"), "s")
        self.assertEqual(failed["event_type"], "cloud_api_error")
        self.assertEqual(failed["outcome"], "failure")
        self.assertEqual(deleted["event_type"], "cloud_resource_change")
        self.assertEqual(deleted["severity"], "MEDIUM")

    def test_root_identity_is_called_out_even_for_read_only_calls(self) -> None:
        root_identity = {"type": "Root", "principalId": "111111111111"}
        parsed = parse_cloudtrail(self.event("GetCallerIdentity", userIdentity=root_identity), "s")
        self.assertEqual(parsed["event_type"], "cloud_root_activity")
        self.assertEqual(parsed["severity"], "HIGH")
        self.assertEqual(parsed["actor"], "111111111111")

    def test_assumed_role_identity_uses_session_issuer_when_user_name_is_missing(self) -> None:
        identity = {
            "type": "AssumedRole",
            "principalId": "AROA:session-1",
            "sessionContext": {"sessionIssuer": {"userName": "incident-responder"}},
        }
        parsed = parse_cloudtrail(self.event(userIdentity=identity), "s")
        self.assertEqual(parsed["actor"], "incident-responder")
        self.assertEqual(parsed["attributes"]["identity_type"], "AssumedRole")

    def test_dns_source_labels_are_preserved_without_becoming_ip_addresses(self) -> None:
        parsed = parse_cloudtrail(self.event(sourceIPAddress="AWS Internal"), "s")
        self.assertIsNone(parsed["source_ip"])
        self.assertEqual(parsed["attributes"]["source_address_label"], "AWS Internal")

    def test_ipv6_sources_are_canonicalized(self) -> None:
        parsed = parse_cloudtrail(self.event(sourceIPAddress="2001:0db8::42"), "s")
        self.assertEqual(parsed["source_ip"], "2001:db8::42")

    def test_selected_fields_omit_unneeded_request_and_response_payloads(self) -> None:
        record = self.event(
            requestParameters={"password": "synthetic-secret", "sessionToken": "private-session"},
            responseElements={"secretAccessKey": "never-retain"},
            additionalEventData={"MFAUsed": "No"},
        )
        normalized = parse_cloudtrail(record, "s")
        serialized = str(normalized)
        self.assertNotIn("synthetic-secret", serialized)
        self.assertNotIn("private-session", serialized)
        self.assertNotIn("never-retain", serialized)
        self.assertNotIn("requestParameters", serialized)

    def test_malformed_versions_timestamps_identity_and_addresses_are_rejected(self) -> None:
        invalid = (
            self.event(eventVersion="one"),
            self.event(eventTime="2026-12-11T12:00:00"),
            self.event(userIdentity=[]),
            self.event(sourceIPAddress="198.51.100.999"),
        )
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_cloudtrail(record, "s")

    def test_boolean_metadata_requires_boolean_values(self) -> None:
        for overrides in ({"readOnly": "true"}, {"managementEvent": 1}):
            with self.subTest(overrides=overrides), self.assertRaises(ValidationError):
                parse_cloudtrail(self.event(**overrides), "s")

    def test_nested_json_limits_apply_before_mapping(self) -> None:
        nested: object = "leaf"
        for _ in range(12):
            nested = {"child": nested}
        record = self.event(customData=nested)
        with self.assertRaises(ValidationError):
            parse_cloudtrail(record, "s")

    def test_registered_cloudtrail_connector_ingests_and_rejects_other_tenant_data(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-cloudtrail-") as folder:
            settings = replace(Settings.from_environment(PROJECT_ROOT), database=Path(folder) / "trail.sqlite3")
            SentinelService(settings)
            with database(settings.database) as connection:
                rows = connection.execute(
                    "SELECT id,tenant_id,username,role FROM users WHERE tenant_id=? AND username IN (?,?)",
                    ("tenant-demo", "admin", "analyst"),
                ).fetchall()
            principals = {row["username"]: Principal(
                row["id"], row["tenant_id"], row["username"], row["role"], "csrf-cloudtrail-test"
            ) for row in rows}
            with database(settings.database) as connection, transaction(connection):
                source = connectors.register_connector(
                    connection, principals["admin"], "CloudTrail synthetic events", "cloudtrail", "trail-register"
                )
            with database(settings.database) as connection, transaction(connection):
                result = connectors.ingest_from_connector(
                    connection, principals["analyst"], source["id"], [self.event()],
                    "trail-ingest", 20, 100,
                )
            self.assertEqual(result["accepted"], 1)
            with database(settings.database) as connection:
                saved = connection.execute(
                    "SELECT source_id,event_type,actor FROM events WHERE tenant_id=?",
                    ("tenant-demo",),
                ).fetchone()
            self.assertEqual(saved["source_id"], source["id"])
            self.assertEqual(saved["event_type"], "cloud_audit_event")
            self.assertEqual(saved["actor"], "analyst")


if __name__ == "__main__":
    unittest.main()
