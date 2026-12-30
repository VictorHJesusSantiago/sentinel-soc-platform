"""Registry-backed ingestion tests for newer defensive log source adapters."""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from sentinel_soc import connectors
from sentinel_soc.config import Settings
from sentinel_soc.identity import Principal
from sentinel_soc.service import SentinelService
from sentinel_soc.storage import database, transaction
from sentinel_soc.validation import ValidationError


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class ExtendedConnectorIngestionTests(unittest.TestCase):
    def principals(self, database_path: Path) -> dict[str, Principal]:
        with database(database_path) as connection:
            rows = connection.execute(
                "SELECT id,tenant_id,username,role FROM users "
                "WHERE tenant_id=? AND username IN (?,?)",
                ("tenant-demo", "admin", "analyst"),
            ).fetchall()
        return {row["username"]: Principal(
            row["id"], row["tenant_id"], row["username"], row["role"], "csrf-extended-feed"
        ) for row in rows}

    def environment(self, folder: str) -> tuple[Settings, dict[str, Principal]]:
        settings = replace(
            Settings.from_environment(PROJECT_ROOT), database=Path(folder) / "extended.sqlite3"
        )
        SentinelService(settings)
        return settings, self.principals(settings.database)

    def sample_records(self) -> dict[str, tuple[str, object, str]]:
        windows_xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><Provider Name="Microsoft-Windows-Security-Auditing" /><EventID>4625</EventID>
  <Level>2</Level><TimeCreated SystemTime="2026-12-10T09:30:00Z" />
  <EventRecordID>9002</EventRecordID><Channel>Security</Channel><Computer>node-2</Computer></System>
  <EventData><Data Name="TargetUserName">synthetic-user</Data><Data Name="IpAddress">203.0.113.22</Data></EventData>
</Event>"""
        zeek = {
            "_path": "conn", "ts": 1796895000.0, "uid": "CsyntheticConn2",
            "id.orig_h": "192.0.2.22", "id.orig_p": 51000,
            "id.resp_h": "198.51.100.22", "id.resp_p": 443,
            "proto": "tcp", "conn_state": "REJ",
        }
        otel = {
            "timeUnixNano": "1796895000000000000", "severityNumber": 17,
            "severityText": "ERROR", "eventName": "api.failure",
            "body": {"stringValue": "synthetic backend error"},
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "api"}}]},
            "attributes": [{"key": "client.address", "value": {"stringValue": "192.0.2.32"}}],
        }
        gcp = {
            "timestamp": "2026-12-10T10:00:00Z",
            "protoPayload": {
                "serviceName": "iam.googleapis.com", "methodName": "google.iam.v1.SetIamPolicy",
                "authenticationInfo": {"principalEmail": "admin@example.test"},
                "requestMetadata": {"callerIp": "192.0.2.42"}, "status": {"code": 0},
            },
            "resource": {"type": "project", "labels": {"project_id": "synthetic-project"}},
        }
        azure = {
            "eventTimestamp": "2026-12-10T10:05:00Z",
            "operationName": {"value": "Microsoft.Authorization/roleAssignments/write"},
            "category": {"value": "Administrative"}, "status": {"value": "Succeeded"},
            "caller": "admin@example.test", "callerIpAddress": "198.51.100.42",
            "authorization": {"action": "Microsoft.Authorization/roleAssignments/write"},
        }
        ocsf = {
            "class_uid": 3002, "class_name": "Authentication", "category_uid": 3,
            "activity_id": 1, "type_uid": 300201, "time": 1796895000000,
            "severity_id": 3, "status_id": 1,
            "metadata": {"version": "1.5.0", "product": {"name": "Synthetic OCSF"}},
            "actor": {"user": {"name": "synthetic-ocsf-user"}},
            "src_endpoint": {"ip": "192.0.2.52"},
        }
        return {
            "windows_event_xml": ("Windows Event XML", [windows_xml], "auth_failure"),
            "zeek": ("Zeek synthetic flow", [zeek], "network_connection_rejected"),
            "opentelemetry": ("OTel synthetic error", [otel], "application_error"),
            "gcp_audit": ("Google Cloud synthetic audit", [gcp], "gcp_policy_change"),
            "azure_activity": ("Azure synthetic activity", [azure], "azure_privilege_change"),
            "ocsf": ("OCSF synthetic event", [ocsf], "auth_success"),
        }

    def test_catalog_adapters_register_and_ingest_normalized_events(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-extended-connectors-") as folder:
            settings, users = self.environment(folder)
            registered = {}
            for kind, (name, _records, _event_type) in self.sample_records().items():
                with self.subTest(kind=kind):
                    with database(settings.database) as connection, transaction(connection):
                        registered[kind] = connectors.register_connector(
                            connection, users["admin"], name, kind, f"register-{kind}"
                        )
            for kind, (_name, records, expected_type) in self.sample_records().items():
                with self.subTest(kind=kind):
                    with database(settings.database) as connection, transaction(connection):
                        response = connectors.ingest_from_connector(
                            connection, users["analyst"], registered[kind]["id"], records,
                            f"ingest-{kind}", 20, 100,
                        )
                    self.assertEqual(response["accepted"], 1)
                    with database(settings.database) as connection:
                        event = connection.execute(
                            "SELECT source_id,event_type,tenant_id FROM events "
                            "WHERE source_id=? AND tenant_id=?",
                            (registered[kind]["id"], users["analyst"].tenant_id),
                        ).fetchone()
                    self.assertIsNotNone(event)
                    self.assertEqual(event["event_type"], expected_type)
                    self.assertEqual(event["source_id"], registered[kind]["id"])

    def test_registered_connector_kinds_are_exposed_in_catalog(self) -> None:
        available = {item["kind"] for item in connectors.connector_catalog()}
        self.assertTrue({"windows_event_xml", "zeek", "opentelemetry", "gcp_audit", "azure_activity", "ocsf"}
                        .issubset(available))
        self.assertEqual(len(available), len(connectors.CONNECTOR_TYPES))

    def test_analyst_cannot_create_a_connector_and_admin_is_required(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-extended-roles-") as folder:
            settings, users = self.environment(folder)
            with database(settings.database) as connection, transaction(connection):
                with self.assertRaises(PermissionError):
                    connectors.register_connector(
                        connection, users["analyst"], "Not allowed", "zeek", "analyst-register"
                    )

    def test_record_source_id_cannot_be_spoofed_through_a_registered_json_connector(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-extended-spoof-") as folder:
            settings, users = self.environment(folder)
            with database(settings.database) as connection, transaction(connection):
                source = connectors.register_connector(
                    connection, users["admin"], "Zeek test connector", "zeek", "spoof-register"
                )
            record = self.sample_records()["zeek"][1][0]
            assert isinstance(record, dict)
            record["source_id"] = "another-tenant-source"
            with database(settings.database) as connection, transaction(connection):
                with self.assertRaises(ValidationError):
                    connectors.ingest_from_connector(
                        connection, users["analyst"], source["id"], [record], "spoof-feed", 20, 100
                    )


if __name__ == "__main__":
    unittest.main()
