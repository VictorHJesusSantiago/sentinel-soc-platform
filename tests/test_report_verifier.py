"""Offline case-report verification and strict import contract tests."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from sentinel_soc.cli import main
from sentinel_soc.report_verifier import (
    MAX_INPUT_BYTES, parse_case_report, verify_case_report, verify_case_report_file,
)
from sentinel_soc.util import canonical_json


def sealed_report() -> dict:
    report = {
        "report_version": 1,
        "generated_at": "2026-12-17T12:00:00+00:00",
        "tenant_id": "tenant-synthetic",
        "case": {"id": "case-synthetic-001", "status": "open"},
        "alert": {"id": "alert-synthetic-001", "events": []},
        "timeline": [],
        "comments": [],
        "attachments": [],
        "playbook_runs": [],
        "collection_status": {
            "timeline": {"total": 0, "included": 0, "truncated": False},
            "comments": {"total": 0, "included": 0, "truncated": False},
            "attachments": {"total": 0, "included": 0, "truncated": False},
            "playbook_runs": {"total": 0, "included": 0, "truncated": False},
            "alert_events": {"total": 0, "included": 0, "truncated": False},
        },
    }
    report["report_integrity"] = {
        "algorithm": "SHA-256",
        "digest": hashlib.sha256(canonical_json(report).encode("utf-8")).hexdigest(),
        "covered_fields": "all report fields except report_integrity",
        "meaning": "content checksum, not a digital signature",
    }
    return report


class ReportVerifierTests(unittest.TestCase):
    def test_valid_report_verifies_canonical_bytes_and_discloses_checksum_scope(self) -> None:
        report = sealed_report()
        result = verify_case_report(report)
        pretty = parse_case_report(json.dumps(report, indent=2).encode("utf-8"))
        self.assertTrue(result.valid)
        self.assertTrue(pretty.valid)
        self.assertIsNone(result.reason)
        self.assertEqual(result.report_version, 1)
        self.assertEqual(result.byte_count, len(canonical_json({
            key: value for key, value in sealed_report().items() if key != "report_integrity"
        }).encode("utf-8")))
        self.assertEqual(len(result.digest or ""), 64)

    def test_changed_evidence_fails_even_when_the_document_remains_valid_json(self) -> None:
        report = sealed_report()
        report["timeline"].append({"summary": "edited evidence"})
        result = verify_case_report(report)
        self.assertFalse(result.valid)
        self.assertEqual(result.reason, "report.collection_counts_inconsistent.timeline")

    def test_changed_case_metadata_fails_by_digest(self) -> None:
        report = sealed_report()
        report["case"]["status"] = "resolved"
        result = verify_case_report(report)
        self.assertFalse(result.valid)
        self.assertEqual(result.reason, "report.digest_mismatch")

    def test_unknown_versions_and_boolean_versions_fail_closed(self) -> None:
        for version in (2, True, "1"):
            with self.subTest(version=version):
                report = sealed_report()
                report["report_version"] = version
                result = verify_case_report(report)
                self.assertFalse(result.valid)
                self.assertEqual(result.reason, "report.unsupported_version")

    def test_collection_completeness_metadata_must_match_exported_rows(self) -> None:
        report = sealed_report()
        report["collection_status"]["comments"]["truncated"] = True
        result = verify_case_report(report)
        self.assertFalse(result.valid)
        self.assertEqual(result.reason, "report.collection_truncation_inconsistent.comments")

    def test_digest_algorithm_and_metadata_are_allowlisted(self) -> None:
        for field, value, expected in (
            ("algorithm", "MD5", "report.algorithm_unsupported"),
            ("covered_fields", "all fields", "report.coverage_unsupported"),
            ("meaning", "authentic signature", "report.integrity_metadata_invalid"),
            ("digest", "not-a-hash", "report.digest_malformed"),
        ):
            with self.subTest(field=field):
                report = sealed_report()
                report["report_integrity"][field] = value
                result = verify_case_report(report)
                self.assertFalse(result.valid)
                self.assertEqual(result.reason, expected)

    def test_duplicate_object_keys_and_nonstandard_numbers_are_rejected(self) -> None:
        duplicate = parse_case_report(b'{"report_version":1,"report_version":1}')
        nonstandard = parse_case_report(b'{"report_version":1,"value":NaN}')
        self.assertEqual(duplicate.reason, "report.duplicate_json_key")
        self.assertEqual(nonstandard.reason, "report.json_invalid")

    def test_malformed_utf8_json_and_root_types_return_safe_results(self) -> None:
        invalid_utf8 = parse_case_report(b"\xff\xfe")
        malformed = parse_case_report(b"{not-json}")
        scalar = parse_case_report(b"[]")
        self.assertEqual(invalid_utf8.reason, "report.utf8_invalid")
        self.assertEqual(malformed.reason, "report.json_invalid")
        self.assertEqual(scalar.reason, "report.root_not_object")

    def test_size_budget_limits_canonical_report_and_file_reads(self) -> None:
        oversized = sealed_report()
        oversized["extra"] = ["x" * 16_384 for _ in range(400)]
        verification = verify_case_report(oversized)
        self.assertEqual(verification.reason, "report.size_exceeded")
        self.assertGreater(verification.byte_count, 5_000_000)
        too_many_bytes = parse_case_report(b" " * (MAX_INPUT_BYTES + 1))
        self.assertEqual(too_many_bytes.reason, "report.input_size_exceeded")

    def test_file_verifier_bounds_reads_and_handles_missing_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-verify-") as temporary:
            path = Path(temporary) / "case-report.json"
            path.write_text(json.dumps(sealed_report()), encoding="utf-8")
            self.assertTrue(verify_case_report_file(path).valid)
            self.assertEqual(verify_case_report_file(path.parent / "missing.json").reason,
                             "report.file_unreadable")
            path.write_bytes(b"x" * (MAX_INPUT_BYTES + 10))
            self.assertEqual(verify_case_report_file(path).reason, "report.input_size_exceeded")

    def test_cli_verifies_a_local_report_without_initializing_the_database(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-verify-cli-") as temporary:
            path = Path(temporary) / "case-report.json"
            path.write_text(json.dumps(sealed_report()), encoding="utf-8")
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                status = main(["verify-report", str(path), "--json"])
            output = json.loads(stdout.getvalue())
            self.assertEqual(status, 0)
            self.assertTrue(output["valid"])
            path.write_text("{}", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                invalid_status = main(["verify-report", str(path)])
            self.assertEqual(invalid_status, 1)


if __name__ == "__main__":
    unittest.main()
