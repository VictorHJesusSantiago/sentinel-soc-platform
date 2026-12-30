"""Case-report export tests for tenant boundaries, redaction, limits, and checksums."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from sentinel_soc import cases
from sentinel_soc.audit_chain import verify_audit_chain
from sentinel_soc.cases import add_attachment, add_comment
from sentinel_soc.config import Settings
from sentinel_soc.identity import Principal
from sentinel_soc.playbooks import execute_simulation
from sentinel_soc.reporting import (
    MAX_REPORT_BYTES, MAX_TIMELINE, build_case_report, serialize_case_report,
)
from sentinel_soc.sanitize import redact_object
from sentinel_soc.service import SentinelService
from sentinel_soc.storage import database, transaction
from sentinel_soc.util import canonical_json


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class CaseReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="sentinel-report-")
        defaults = Settings.from_environment(PROJECT_ROOT)
        self.settings = replace(
            defaults,
            database=Path(self.temporary.name) / "report.sqlite3",
            demo_feed=PROJECT_ROOT / "sentinel_soc" / "synthetic_events.jsonl",
            allow_demo_reset=True,
        )
        self.service = SentinelService(self.settings)
        self.responder = self._principal("responder", "tenant-demo")
        self.analyst = self._principal("analyst", "tenant-demo")
        self._case_id: str | None = None

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _principal(self, username: str, tenant_id: str) -> Principal:
        with database(self.settings.database) as connection:
            row = connection.execute(
                "SELECT id,tenant_id,username,role FROM users WHERE tenant_id=? AND username=?",
                (tenant_id, username),
            ).fetchone()
        if row is None:
            raise AssertionError("synthetic analyst account was not seeded")
        return Principal(row["id"], row["tenant_id"], row["username"], row["role"], "csrf-report-test")

    def _case(self) -> str:
        if self._case_id is not None:
            return self._case_id
        run = self.service.run_demo(self.responder, "report-simulation-0001")
        alert = next(item for item in run["alerts"] if item["title"] == "Threat indicator matched")
        detail = self.service.create_case_from_alert(
            self.responder, alert["id"], "report-case-create-0001",
        )
        self._case_id = detail["id"]
        return self._case_id

    def _build(self, tenant_id: str = "tenant-demo") -> dict:
        with database(self.settings.database) as connection:
            report = build_case_report(
                connection, tenant_id, self._case(), "2026-12-17T12:00:00+00:00",
            )
        if report is None:
            raise AssertionError("expected tenant case report was not found")
        return report

    def test_report_contains_alert_and_timeline_with_reproducible_checksum(self) -> None:
        report = self._build()
        integrity = report.pop("report_integrity")
        expected = hashlib.sha256(canonical_json(report).encode("utf-8")).hexdigest()
        self.assertEqual(report["report_version"], 1)
        self.assertEqual(report["case"]["id"], self._case())
        self.assertEqual(report["alert"]["title"], "Threat indicator matched")
        self.assertTrue(report["timeline"])
        self.assertEqual(integrity["algorithm"], "SHA-256")
        self.assertEqual(integrity["digest"], expected)
        self.assertIn("not a digital signature", integrity["meaning"])

    def test_report_redacts_comment_and_contains_attachment_metadata_only(self) -> None:
        case_id = self._case()
        with database(self.settings.database) as connection, transaction(connection):
            add_comment(connection, self.analyst, case_id,
                        "Contact analyst@example.org; token=report-private-secret",
                        "report-comment-0001")
            attachment = add_attachment(
                connection, self.responder, case_id, "triage.json",
                b'{"password":"report-attachment-secret","note":"reviewed"}',
                4096, "report-attachment-0001",
            )
        report = self._build()
        serialized = serialize_case_report(report)
        self.assertIn("[REDACTED_EMAIL]", serialized)
        self.assertIn("[REDACTED]", serialized)
        self.assertNotIn("report-private-secret", serialized)
        self.assertNotIn("analyst@example.org", serialized)
        self.assertNotIn("report-attachment-secret", serialized)
        metadata = next(item for item in report["attachments"] if item["id"] == attachment["id"])
        self.assertIn("sha256", metadata)
        self.assertNotIn("content", metadata)

    def test_case_report_is_scoped_to_the_requested_tenant(self) -> None:
        case_id = self._case()
        with database(self.settings.database) as connection:
            report = build_case_report(connection, "tenant-blue", case_id)
        self.assertIsNone(report)

    def test_malformed_timeline_evidence_is_replaced_without_leaking_raw_text(self) -> None:
        case_id = self._case()
        with database(self.settings.database) as connection, transaction(connection):
            row = connection.execute(
                "SELECT id FROM timeline WHERE tenant_id=? AND case_id=? ORDER BY id LIMIT 1",
                ("tenant-demo", case_id),
            ).fetchone()
            connection.execute(
                "UPDATE timeline SET evidence_json=? WHERE id=?",
                ("broken report-hidden-secret {", row["id"]),
            )
        report = self._build()
        serialized = serialize_case_report(report)
        self.assertNotIn("report-hidden-secret", serialized)
        self.assertTrue(any(item["evidence"].get("validation") for item in report["timeline"]))

    def test_timeline_export_is_bounded_and_reports_truncation(self) -> None:
        case_id = self._case()
        with database(self.settings.database) as connection, transaction(connection):
            connection.executemany(
                "INSERT INTO timeline(id,tenant_id,case_id,actor_id,kind,summary,evidence_json,created_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                [(f"timeline-extra-{index:04d}", "tenant-demo", case_id, self.analyst.id,
                  "evidence.reviewed", "Synthetic bounded report entry", "{}",
                  f"2026-12-17T13:{index // 60:02d}:{index % 60:02d}+00:00")
                 for index in range(MAX_TIMELINE + 3)],
            )
        report = self._build()
        status = report["collection_status"]["timeline"]
        self.assertEqual(len(report["timeline"]), MAX_TIMELINE)
        serialized = json.loads(serialize_case_report(report))
        self.assertEqual(len(serialized["timeline"]), MAX_TIMELINE)
        self.assertEqual(status["included"], MAX_TIMELINE)
        self.assertGreater(status["total"], status["included"])
        self.assertTrue(status["truncated"])

    def test_playbook_run_is_exported_as_a_simulated_plan(self) -> None:
        case_id = self._case()
        with database(self.settings.database) as connection, transaction(connection):
            run = execute_simulation(
                connection, self.responder, case_id, "endpoint-review", "report-playbook-0001",
            )
            self.assertFalse(run["executed"])
        report = self._build()
        saved = next(item for item in report["playbook_runs"] if item["id"] == run["id"])
        self.assertEqual(saved["result"]["mode"], "simulation")
        self.assertTrue(all(not step["external_side_effect"] for step in saved["result"]["actions"]))

    def test_report_json_is_stable_and_unknown_versions_fail_closed(self) -> None:
        report = self._build()
        self.assertEqual(serialize_case_report(report), serialize_case_report(report))
        report["report_version"] = 999
        with self.assertRaisesRegex(ValueError, "format is unsupported"):
            serialize_case_report(report)

    def test_report_serializer_rejects_payloads_over_five_megabytes(self) -> None:
        too_large = {"report_version": 1, "events": ["x" * 16_384 for _ in range(400)]}
        with self.assertRaisesRegex(ValueError, "5 MB"):
            serialize_case_report(too_large)

    def test_redaction_list_limit_can_be_raised_only_within_a_safe_bound(self) -> None:
        sample = list(range(1_001))
        self.assertEqual(len(redact_object(sample)), 500)
        self.assertEqual(len(redact_object(sample, maximum_list_items=MAX_TIMELINE)), MAX_TIMELINE)
        for invalid_limit in (-1, 10_001):
            with self.subTest(limit=invalid_limit), self.assertRaisesRegex(ValueError, "maximum list"):
                redact_object(sample, maximum_list_items=invalid_limit)

    def test_report_generation_does_not_change_the_audit_chain(self) -> None:
        self._case()
        before = self._build()
        with database(self.settings.database) as connection:
            status = verify_audit_chain(connection, "tenant-demo")
        after = self._build()
        self.assertTrue(status["valid"])
        self.assertEqual(before["case"]["id"], after["case"]["id"])
        self.assertEqual(before["report_integrity"]["digest"], after["report_integrity"]["digest"])


if __name__ == "__main__":
    unittest.main()
