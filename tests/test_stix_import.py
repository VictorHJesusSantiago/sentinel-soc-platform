"""STIX 2.1 exact-pattern import and tenant-isolation tests."""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from sentinel_soc import intel
from sentinel_soc.config import Settings
from sentinel_soc.identity import Principal
from sentinel_soc.service import SentinelService
from sentinel_soc.stix import parse_stix_bundle
from sentinel_soc.storage import database
from sentinel_soc.validation import ValidationError


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class StixImportTests(unittest.TestCase):
    def indicator(self, index: int, pattern: str, **overrides: object) -> dict[str, object]:
        value: dict[str, object] = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--00000000-0000-4000-8000-{index:012d}",
            "created": "2026-12-01T00:00:00Z",
            "modified": "2026-12-02T00:00:00Z",
            "valid_from": "2026-12-02T00:00:00Z",
            "pattern_type": "stix",
            "pattern_version": "2.1",
            "pattern": pattern,
            "name": f"Synthetic indicator {index}",
            "confidence": 80,
        }
        value.update(overrides)
        return value

    def bundle(self, objects: list[object], **overrides: object) -> dict[str, object]:
        value: dict[str, object] = {
            "type": "bundle",
            "id": "bundle--00000000-0000-4000-8000-000000000001",
            "objects": objects,
        }
        value.update(overrides)
        return value

    def test_exact_ipv4_ipv6_domain_and_sha256_patterns_are_converted(self) -> None:
        digest = "a" * 64
        objects = [
            self.indicator(1, "[ipv4-addr:value = '198.51.100.7/32']"),
            self.indicator(2, "[ipv6-addr:value = '2001:0db8::7/128']"),
            self.indicator(3, "[domain-name:value = 'MALWARE.EXAMPLE.TEST']"),
            self.indicator(4, f"[file:hashes.'SHA-256' = '{digest}']"),
        ]
        converted = parse_stix_bundle(self.bundle(objects))
        self.assertEqual([item["indicator_type"] for item in converted["indicators"]],
                         ["ipv4", "ipv6", "domain", "sha256"])
        self.assertEqual(converted["indicators"][0]["value"], "198.51.100.7")
        self.assertEqual(converted["indicators"][1]["value"], "2001:db8::7")
        self.assertEqual(converted["indicators"][2]["value"], "malware.example.test")
        self.assertEqual(converted["indicators"][3]["value"], "a" * 64)

    def test_non_indicator_objects_are_skipped_and_confidence_is_preserved(self) -> None:
        identity = {"type": "identity", "id": "identity--synthetic"}
        bundle = self.bundle([identity, self.indicator(1, "[ipv4-addr:value = '203.0.113.8']", confidence=66)])
        converted = parse_stix_bundle(bundle)
        self.assertEqual(converted["skipped_objects"], 1)
        self.assertEqual(converted["indicators"][0]["confidence"], 66)

    def test_non_stix_pattern_languages_and_revoked_indicators_are_skipped(self) -> None:
        unsupported = self.indicator(1, "[ipv4-addr:value = '192.0.2.2']", pattern_type="yara")
        revoked = self.indicator(2, "[ipv4-addr:value = '192.0.2.3']", revoked=True)
        converted = parse_stix_bundle(self.bundle([unsupported, revoked,
            self.indicator(3, "[domain-name:value = 'host.example.test']")]))
        self.assertEqual(converted["skipped_objects"], 2)
        self.assertEqual(len(converted["indicators"]), 1)

    def test_exact_hash_patterns_support_quoted_and_unquoted_sha256_keys(self) -> None:
        digest = "0123456789abcdef" * 4
        quoted = self.indicator(1, f"[file:hashes.'SHA-256' = '{digest}']")
        unquoted = self.indicator(2, f"[file:hashes.SHA-256 = '{digest}']")
        converted = parse_stix_bundle(self.bundle([quoted, unquoted]))
        self.assertEqual(len(converted["indicators"]), 2)
        self.assertEqual(converted["indicators"][0]["value"], digest)

    def test_cidr_patterns_are_supported_only_when_they_identify_one_host(self) -> None:
        host = self.indicator(1, "[ipv4-addr:value = '192.0.2.8/32']")
        broad = self.indicator(2, "[ipv4-addr:value = '192.0.2.0/24']")
        self.assertEqual(parse_stix_bundle(self.bundle([host]))["indicators"][0]["value"], "192.0.2.8")
        with self.assertRaises(ValidationError):
            parse_stix_bundle(self.bundle([broad]))

    def test_or_compound_and_wildcard_patterns_are_rejected(self) -> None:
        invalid_patterns = (
            "[ipv4-addr:value = '192.0.2.1' OR ipv4-addr:value = '192.0.2.2']",
            "[domain-name:value LIKE '%.example.test']",
            "[url:value = 'https://example.test']",
            "[file:hashes.'MD5' = '0123456789abcdef']",
        )
        for index, pattern in enumerate(invalid_patterns, start=1):
            with self.subTest(pattern=pattern), self.assertRaises(ValidationError):
                parse_stix_bundle(self.bundle([self.indicator(index, pattern)]))

    def test_bundle_type_objects_and_uuid_identifiers_are_required(self) -> None:
        valid_indicator = self.indicator(1, "[ipv4-addr:value = '192.0.2.1']")
        invalid = (
            {"type": "identity", "id": "bundle--00000000-0000-4000-8000-000000000001", "objects": [valid_indicator]},
            self.bundle([valid_indicator], id="bundle--invalid"),
            self.bundle([{**valid_indicator, "id": "indicator--not-a-uuid"}]),
            self.bundle(["not-an-object"]),
        )
        for document in invalid:
            with self.subTest(document=document), self.assertRaises(ValidationError):
                parse_stix_bundle(document)

    def test_indicator_spec_version_and_timestamps_are_validated(self) -> None:
        baseline = self.indicator(1, "[ipv4-addr:value = '192.0.2.1']")
        invalid = (
            {**baseline, "spec_version": "2.0"},
            {**baseline, "created": "2026-12-01T00:00:00"},
            {**baseline, "modified": "not-a-time"},
            {**baseline, "valid_from": "2026-12-02T00:00:00"},
            {**baseline, "modified": "2026-11-30T00:00:00Z"},
            {**baseline, "valid_until": "2026-12-02T00:00:00Z"},
        )
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_stix_bundle(self.bundle([record]))

    def test_indicator_confidence_revocation_pattern_version_and_description_are_checked(self) -> None:
        baseline = self.indicator(1, "[ipv4-addr:value = '192.0.2.1']")
        invalid = (
            {**baseline, "confidence": True},
            {**baseline, "confidence": 101},
            {**baseline, "revoked": "false"},
            {**baseline, "pattern_version": "3.0"},
            {**baseline, "description": "d" * 501},
        )
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValidationError):
                parse_stix_bundle(self.bundle([record]))

    def test_duplicate_indicator_ids_and_empty_supported_results_fail_closed(self) -> None:
        item = self.indicator(1, "[ipv4-addr:value = '192.0.2.1']")
        with self.assertRaises(ValidationError):
            parse_stix_bundle(self.bundle([item, item]))
        with self.assertRaises(ValidationError):
            parse_stix_bundle(self.bundle([self.indicator(2, "[domain-name:value = 'a.example']",
                                                              pattern_type="yara")]))

    def test_bundle_object_limit_is_enforced(self) -> None:
        with self.assertRaises(ValidationError):
            parse_stix_bundle(self.bundle([{}] * 3), maximum=2)

    def test_platform_import_is_tenant_scoped_and_deduplicates_values(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-stix-import-") as folder:
            settings = replace(Settings.from_environment(PROJECT_ROOT), database=Path(folder) / "stix.sqlite3")
            service = SentinelService(settings)
            with database(settings.database) as connection:
                rows = connection.execute(
                    "SELECT id,tenant_id,username,role FROM users WHERE username IN (?,?)",
                    ("admin", "analyst"),
                ).fetchall()
            users = {row["username"]: Principal(
                row["id"], row["tenant_id"], row["username"], row["role"], "csrf-stix-import"
            ) for row in rows}
            payload = self.bundle([self.indicator(1, "[domain-name:value = 'feed.example.test']")])
            first = service.import_intel(users["admin"], payload, "stix-import-1")
            second = service.import_intel(users["admin"], payload, "stix-import-2")
            self.assertEqual(first["inserted"], 1)
            self.assertEqual(first["bundle_id"], payload["id"])
            self.assertEqual(second["duplicates"], 1)
            with self.assertRaises(PermissionError):
                service.import_intel(users["analyst"], payload, "stix-import-analyst")
            with database(settings.database) as connection:
                demo_count = connection.execute(
                    "SELECT COUNT(*) FROM threat_indicators WHERE tenant_id='tenant-demo'"
                ).fetchone()[0]
                other_count = connection.execute(
                    "SELECT COUNT(*) FROM threat_indicators WHERE tenant_id='tenant-other'"
                ).fetchone()[0]
            self.assertEqual(demo_count, 1)
            self.assertEqual(other_count, 0)

    def test_intel_import_function_accepts_normalized_stix_conversion(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-stix-direct-") as folder:
            settings = replace(Settings.from_environment(PROJECT_ROOT), database=Path(folder) / "direct.sqlite3")
            SentinelService(settings)
            payload = self.bundle([self.indicator(1, "[ipv4-addr:value = '203.0.113.9']")])
            with database(settings.database) as connection:
                result = intel.import_stix(connection, "tenant-demo", payload)
            self.assertEqual(result["inserted"], 1)
            self.assertEqual(result["skipped_objects"], 0)


if __name__ == "__main__":
    unittest.main()
