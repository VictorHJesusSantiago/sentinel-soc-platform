"""End-to-end assurance for alert-to-case defensive response workflows."""

from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from sentinel_soc import cases
from sentinel_soc.audit import list_audit
from sentinel_soc.cases import add_attachment, add_comment, assign_case, transition_case
from sentinel_soc.config import Settings
from sentinel_soc.identity import Principal
from sentinel_soc.playbooks import execute_simulation
from sentinel_soc.service import SentinelService
from sentinel_soc.storage import database, transaction
from sentinel_soc.util import now_utc


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class DefensiveWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="sentinel-workflow-")
        base = Settings.from_environment(PROJECT_ROOT)
        self.settings = replace(
            base,
            database=Path(self.temporary.name) / "workspace.sqlite3",
            demo_feed=PROJECT_ROOT / "sentinel_soc" / "synthetic_events.jsonl",
            allow_demo_reset=True,
        )
        self.service = SentinelService(self.settings)
        self.request_id = "test-request-0001"
        self.admin = self.principal("admin", "tenant-demo")
        self.analyst = self.principal("analyst", "tenant-demo")
        self.responder = self.principal("responder", "tenant-demo")
        self.viewer = self.principal("viewer", "tenant-demo")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def principal(self, username: str, tenant_id: str) -> Principal:
        with database(self.settings.database) as connection:
            row = connection.execute(
                "SELECT id,tenant_id,username,role FROM users WHERE tenant_id=? AND username=?",
                (tenant_id, username),
            ).fetchone()
            self.assertIsNotNone(row)
            return Principal(row["id"], row["tenant_id"], row["username"], row["role"],
                             f"csrf-{username}-test-token")

    def test_synthetic_feed_detects_temporal_and_indicator_signals(self) -> None:
        result = self.service.run_demo(self.responder, self.request_id)
        self.assertEqual(result["mode"], "synthetic-only")
        self.assertEqual(result["events_in_fixture"], 14)
        self.assertEqual(result["ingestion"]["accepted"], 14)
        self.assertGreaterEqual(len(result["alerts"]), 4)
        self.assertEqual(len(result["false_positive_candidates"]), 1)
        names = {alert["title"] for alert in result["alerts"]}
        self.assertIn("Repeated authentication failures", names)
        self.assertIn("Successful sign-in after failures", names)
        self.assertIn("Privileged role change", names)
        self.assertIn("Threat indicator matched", names)
        self.assertIn("Rapid country change", names)

    def test_case_can_be_triaged_assigned_documented_and_closed(self) -> None:
        simulation = self.service.run_demo(self.responder, self.request_id)
        alert = next(item for item in simulation["alerts"]
                     if item["title"] == "Threat indicator matched")
        detail = self.service.create_case_from_alert(self.responder, alert["id"], "case-create-req")
        self.assertEqual(detail["status"], "open")
        self.assertEqual(detail["alert_id"], alert["id"])
        self.assertGreaterEqual(len(detail["timeline"]), 2)
        with database(self.settings.database) as connection, transaction(connection):
            assigned = assign_case(connection, self.analyst, detail["id"], self.analyst.id,
                                    "case-assign-req")
            self.assertEqual(assigned["assignee_id"], self.analyst.id)
            note = add_comment(connection, self.analyst, detail["id"],
                               "Checked with analyst@example.org; token=temporary-test-value",
                               "case-comment-req")
            self.assertIn("[REDACTED_EMAIL]", note["body"])
            self.assertIn("[REDACTED]", note["body"])
            attachment = add_attachment(
                connection, self.responder, detail["id"], "../triage.json",
                b'{"password":"temporary-test-value","observation":"reserved lab address"}',
                4096, "case-attachment-req",
            )
            stored = cases.get_attachment(connection, "tenant-demo", attachment["id"])
            self.assertEqual(stored["filename"], "triage.json")
            self.assertNotIn(b"temporary-test-value", stored["content"])
            self.assertIn(b"[REDACTED]", stored["content"])
            run = execute_simulation(connection, self.responder, detail["id"],
                                     "endpoint-review", "case-playbook-req")
            self.assertFalse(run["executed"])
            self.assertTrue(all(not action["external_side_effect"] for action in run["actions"]))
            changed = transition_case(connection, self.responder, detail["id"],
                                      "resolved", "case-resolve-req")
            self.assertEqual(changed["status"], "resolved")
            closed_alert = cases.triage_alert(connection, self.responder, alert["id"],
                                              "closed", "alert-close-req")
            self.assertEqual(closed_alert["status"], "closed")
        with database(self.settings.database) as connection:
            final = cases.case_detail(connection, "tenant-demo", detail["id"])
            audit = list_audit(connection, "tenant-demo", 100)
        self.assertEqual(final["status"], "resolved")
        self.assertEqual(final["assignee"], "analyst")
        self.assertEqual(len(final["comments"]), 1)
        self.assertEqual(len(final["attachments"]), 1)
        self.assertTrue(any(entry["action"] == "playbook.simulated" for entry in audit))
        self.assertTrue(any(item["kind"] == "evidence.attachment" for item in final["timeline"]))

    def test_false_positive_candidate_can_be_labelled_by_analyst(self) -> None:
        report = self.service.run_demo(self.analyst, "false-positive-run-01")
        candidate = report["false_positive_candidates"][0]
        with database(self.settings.database) as connection, transaction(connection):
            result = cases.triage_alert(connection, self.analyst, candidate["id"],
                                         "false_positive", "label-noise-test-01")
        self.assertEqual(result["status"], "false_positive")

    def test_severity_and_alert_evidence_are_visible_in_the_case_timeline(self) -> None:
        report = self.service.run_demo(self.responder, "timeline-demo-run")
        target = next(item for item in report["alerts"] if item["severity"] == "CRITICAL")
        detail = self.service.create_case_from_alert(self.responder, target["id"], "critical-case-req")
        entries = detail["timeline"]
        self.assertTrue(any(item["kind"] == "evidence.linked" for item in entries))
        linked = [item["evidence"]["event_id"] for item in entries
                  if item["kind"] == "evidence.linked"]
        self.assertGreaterEqual(len(linked), 1)
        with database(self.settings.database) as connection:
            saved = cases.alert_detail(connection, "tenant-demo", target["id"])
        self.assertEqual(saved["severity"], "CRITICAL")
        self.assertTrue(saved["events"])

    def test_attachment_rejects_unsupported_and_malformed_content(self) -> None:
        case_id = self._manual_case()
        with database(self.settings.database) as connection, transaction(connection):
            with self.assertRaises(ValueError):
                add_attachment(connection, self.responder, case_id, "program.exe", b"text",
                               4096, "bad-extension-req")
            with self.assertRaises(ValueError):
                add_attachment(connection, self.responder, case_id, "broken.json", b"{oops",
                               4096, "bad-json-req")
            with self.assertRaises(ValueError):
                add_attachment(connection, self.responder, case_id, "binary.txt", b"\xff\x00",
                               4096, "bad-encoding-req")
            self.assertEqual(connection.execute(
                "SELECT COUNT(*) FROM attachments WHERE case_id=?", (case_id,)
            ).fetchone()[0], 0)

    def test_case_state_machine_rejects_invalid_transition(self) -> None:
        case_id = self._manual_case()
        with database(self.settings.database) as connection, transaction(connection):
            with self.assertRaises(PermissionError):
                transition_case(connection, self.analyst, case_id, "closed", "invalid-close-req")
            with self.assertRaises(ValueError):
                transition_case(connection, self.responder, case_id, "finished", "invalid-state-req")
            self.assertEqual(connection.execute(
                "SELECT status FROM cases WHERE tenant_id=? AND id=?",
                ("tenant-demo", case_id),
            ).fetchone()["status"], "open")

    def test_case_assignment_cannot_cross_tenant(self) -> None:
        case_id = self._manual_case()
        with database(self.settings.database) as connection:
            blue = connection.execute(
                "SELECT id FROM users WHERE tenant_id='tenant-blue' LIMIT 1"
            ).fetchone()["id"]
        with database(self.settings.database) as connection, transaction(connection):
            with self.assertRaises(ValueError):
                assign_case(connection, self.analyst, case_id, blue, "cross-tenant-assign")

    def _manual_case(self) -> str:
        with database(self.settings.database) as connection, transaction(connection):
            created = cases.create_case(connection, self.analyst, "Manual synthetic review",
                                        "Investigate a demonstration event without a linked alert.",
                                        "medium", "manual-case-create")
        return created["id"]


if __name__ == "__main__":
    unittest.main()
