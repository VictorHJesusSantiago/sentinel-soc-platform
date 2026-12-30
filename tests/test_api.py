"""WSGI contract tests for HTTP authentication, CSRF, and analyst routes."""

from __future__ import annotations

import io
import hashlib
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any

from sentinel_soc.config import Settings
from sentinel_soc.report_verifier import verify_case_report
from sentinel_soc.server import create_application
from sentinel_soc.service import SentinelService
from sentinel_soc.util import canonical_json


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class ApiContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="sentinel-api-")
        defaults = Settings.from_environment(PROJECT_ROOT)
        settings = replace(defaults, database=Path(self.temporary.name) / "api.sqlite3")
        self.service = SentinelService(settings)
        self.application = create_application(self.service)
        self.cookie = ""
        self.csrf = ""

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def call(self, path: str, method: str = "GET", payload: Any = None,
             cookie: str | None = None, csrf: str | None = None,
             content_type: str = "application/json", raw_body: bytes | None = None,
             host: str = "127.0.0.1:8080") -> tuple[int, dict[str, str], Any]:
        if raw_body is None and payload is not None:
            raw_body = json.dumps(payload).encode("utf-8")
        content = raw_body or b""
        path_info, separator, query = path.partition("?")
        environ: dict[str, Any] = {
            "REQUEST_METHOD": method,
            "PATH_INFO": path_info,
            "QUERY_STRING": query if separator else "",
            "CONTENT_LENGTH": str(len(content)),
            "CONTENT_TYPE": content_type,
            "HTTP_HOST": host,
            "REMOTE_ADDR": "127.0.0.1",
            "wsgi.input": io.BytesIO(content),
        }
        if cookie:
            environ["HTTP_COOKIE"] = cookie
        if csrf:
            environ["HTTP_X_CSRF_TOKEN"] = csrf
        captured: dict[str, Any] = {}

        def start_response(status: str, headers: list[tuple[str, str]]) -> None:
            captured["status"] = int(status.split(" ", 1)[0])
            captured["headers"] = dict(headers)

        body = b"".join(self.application(environ, start_response))
        response_type = captured["headers"].get("Content-Type", "")
        parsed = json.loads(body) if "application/json" in response_type else body.decode("utf-8")
        return captured["status"], captured["headers"], parsed

    def login(self, username: str, password: str, tenant: str = "tenant-demo") -> dict[str, Any]:
        status, headers, body = self.call("/api/login", "POST", {
            "tenant_id": tenant, "username": username, "password": password,
        })
        self.assertEqual(status, 200, body)
        self.cookie = headers["Set-Cookie"].split(";", 1)[0]
        self.csrf = body["csrf_token"]
        self.assertEqual(body["tenant_id"], tenant)
        return body

    def test_health_is_public_but_dashboard_requires_a_session(self) -> None:
        health, headers, result = self.call("/api/health")
        self.assertEqual(health, 200)
        self.assertEqual(result["status"], "ok")
        self.assertIn("Content-Security-Policy", headers)
        unauthorized, _, error = self.call("/api/dashboard")
        self.assertEqual(unauthorized, 401)
        self.assertEqual(error["error"], "sign in is required")

    def test_analyst_workspace_contains_the_audit_integrity_panel(self) -> None:
        status, headers, markup = self.call("/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers["Content-Type"])
        self.assertIn('id="audit-panel"', markup)
        self.assertIn('id="audit-chain-status"', markup)
        self.assertIn('id="export-case-report"', markup)

    def test_viewer_cannot_export_sensitive_case_reports(self) -> None:
        self.login("viewer", "ChangeMe-Viewer-8421")
        status, _, body = self.call(
            "/api/cases/case-not-visible/report", cookie=self.cookie,
        )
        self.assertEqual(status, 403)
        self.assertIn("role", body["error"])

    def test_responder_downloads_redacted_case_report_with_checksum(self) -> None:
        self.login("responder", "ChangeMe-Responder-8421")
        simulation_status, _, simulation = self.call(
            "/api/simulator/run", "POST", {}, cookie=self.cookie, csrf=self.csrf,
        )
        self.assertEqual(simulation_status, 200, simulation)
        alert = next(item for item in simulation["alerts"] if item["title"] == "Threat indicator matched")
        case_status, _, opened = self.call(
            f"/api/alerts/{alert['id']}/cases", "POST", {}, cookie=self.cookie, csrf=self.csrf,
        )
        self.assertEqual(case_status, 201, opened)
        comment_status, _, _ = self.call(
            f"/api/cases/{opened['id']}/comments", "POST",
            {"body": "analyst@example.org token=report-api-secret"},
            cookie=self.cookie, csrf=self.csrf,
        )
        self.assertEqual(comment_status, 201)
        report_status, headers, report = self.call(
            f"/api/cases/{opened['id']}/report", cookie=self.cookie,
        )
        self.assertEqual(report_status, 200, report)
        self.assertIn("application/json", headers["Content-Type"])
        self.assertEqual(headers["Content-Disposition"], 'attachment; filename="case-report.json"')
        verification = verify_case_report(report)
        self.assertTrue(verification.valid, verification.reason)
        digest = report.pop("report_integrity")["digest"]
        self.assertEqual(digest, hashlib.sha256(canonical_json(report).encode("utf-8")).hexdigest())
        self.assertEqual(report["case"]["id"], opened["id"])
        self.assertIn("[REDACTED_EMAIL]", json.dumps(report))
        self.assertNotIn("report-api-secret", json.dumps(report))
        audit_status, _, audit = self.call("/api/audit", cookie=self.cookie)
        self.assertEqual(audit_status, 200, audit)
        self.assertTrue(audit["integrity"]["valid"])
        self.assertEqual(audit["entries"][0]["action"], "case.report.exported")
        self.assertEqual(audit["entries"][0]["details"]["digest"], digest)

    def test_login_cookie_is_http_only_strict_and_uses_tenant_context(self) -> None:
        principal = self.login("analyst", "ChangeMe-Analyst-8421")
        self.assertEqual(principal["role"], "analyst")
        cookie_header = self.call("/api/session", cookie=self.cookie)[1]
        self.assertEqual(cookie_header["Cache-Control"], "no-store")
        session_status, _, session = self.call("/api/session", cookie=self.cookie)
        self.assertEqual(session_status, 200)
        self.assertTrue(session["authenticated"])
        self.assertEqual(session["csrf_token"], self.csrf)

    def test_mutating_routes_require_csrf_even_with_a_valid_session(self) -> None:
        self.login("responder", "ChangeMe-Responder-8421")
        status, _, result = self.call("/api/simulator/run", "POST", {}, cookie=self.cookie)
        self.assertEqual(status, 403)
        self.assertIn("CSRF", result["error"])
        accepted, _, report = self.call("/api/simulator/run", "POST", {},
                                        cookie=self.cookie, csrf=self.csrf)
        self.assertEqual(accepted, 200, report)
        self.assertEqual(report["ingestion"]["accepted"], 14)

    def test_tenant_switch_requires_credentials_from_that_tenant(self) -> None:
        denied, _, error = self.call("/api/login", "POST", {
            "tenant_id": "tenant-blue", "username": "analyst",
            "password": "ChangeMe-Analyst-8421",
        })
        self.assertEqual(denied, 401)
        self.assertEqual(error["error"], "invalid username or password")
        self.login("blue-analyst", "ChangeMe-Blue-8421", "tenant-blue")
        result_status, _, dashboard = self.call("/api/dashboard", cookie=self.cookie)
        self.assertEqual(result_status, 200)
        self.assertEqual(dashboard["metrics"]["counts"]["events_total"], 0)

    def test_analyst_can_triage_but_cannot_import_threat_intelligence(self) -> None:
        self.login("analyst", "ChangeMe-Analyst-8421")
        status, _, forbidden = self.call("/api/threat-intel/import", "POST", {
            "source": "test-feed", "indicators": [{"indicator_type": "ipv4",
             "value": "192.0.2.250", "confidence": 25}],
        }, cookie=self.cookie, csrf=self.csrf)
        self.assertEqual(status, 403)
        self.assertIn("tenant_admin", forbidden["error"])

    def test_admin_can_register_connector_and_ingest_json(self) -> None:
        self.login("admin", "ChangeMe-Admin-8421")
        status, _, connector = self.call("/api/connectors", "POST", {
            "name": "Local JSON connector", "kind": "json",
        }, cookie=self.cookie, csrf=self.csrf)
        self.assertEqual(status, 201, connector)
        event = {
            "occurred_at": "2026-12-11T12:00:00Z", "event_type": "health_check",
            "severity": "INFO", "actor": "test-worker", "outcome": "success",
            "attributes": {"sample": "tenant-scoped"},
        }
        ingested, _, report = self.call(f"/api/connectors/{connector['id']}/ingest", "POST",
            {"records": [event]}, cookie=self.cookie, csrf=self.csrf)
        self.assertEqual(ingested, 202, report)
        self.assertEqual(report["accepted"], 1)
        events_status, _, events = self.call("/api/events?event_type=health_check", cookie=self.cookie)
        self.assertEqual(events_status, 200)
        self.assertEqual(events["events"][0]["actor"], "test-worker")

    def test_threat_intelligence_endpoint_imports_stix_indicator_bundles(self) -> None:
        self.login("admin", "ChangeMe-Admin-8421")
        payload = {
            "type": "bundle",
            "id": "bundle--00000000-0000-4000-8000-000000000009",
            "objects": [{
                "type": "indicator", "spec_version": "2.1",
                "id": "indicator--00000000-0000-4000-8000-000000000009",
                "created": "2026-12-01T00:00:00Z", "modified": "2026-12-02T00:00:00Z",
                "valid_from": "2026-12-02T00:00:00Z", "pattern_type": "stix",
                "pattern": "[ipv4-addr:value = '203.0.113.99']",
                "name": "Synthetic reserved-address watch", "confidence": 80,
            }],
        }
        status, _, result = self.call("/api/threat-intel/import", "POST", payload,
                                      cookie=self.cookie, csrf=self.csrf)
        self.assertEqual(status, 201, result)
        self.assertEqual(result["inserted"], 1)
        self.assertEqual(result["bundle_id"], payload["id"])

    def test_logout_revokes_the_server_side_session_and_expires_cookie(self) -> None:
        self.login("viewer", "ChangeMe-Viewer-8421")
        status, headers, result = self.call("/api/logout", "POST", {},
                                            cookie=self.cookie, csrf=self.csrf)
        self.assertEqual(status, 200, result)
        self.assertIn("Max-Age=0", headers["Set-Cookie"])
        session_status, _, session = self.call("/api/session", cookie=self.cookie)
        self.assertEqual(session_status, 200)
        self.assertFalse(session["authenticated"])

    def test_host_validation_and_malformed_json_fail_closed(self) -> None:
        host_status, _, _ = self.call("/api/health", host="attacker.example")
        self.assertEqual(host_status, 400)
        malformed, _, error = self.call("/api/login", "POST", raw_body=b"{broken")
        self.assertEqual(malformed, 400)
        self.assertIn("valid JSON", error["error"])

    def test_repeated_bad_logins_receive_a_temporary_local_rate_limit(self) -> None:
        final_body = {}
        for attempt in range(9):
            status, _, final_body = self.call("/api/login", "POST", {
                "tenant_id": "tenant-demo", "username": "viewer", "password": "incorrect-passphrase",
            })
            self.assertEqual(status, 401)
        self.assertIn("rate limited", final_body["error"])

    def test_audit_endpoint_reports_integrity_for_the_authenticated_tenant(self) -> None:
        self.login("analyst", "ChangeMe-Analyst-8421")
        status, _, result = self.call("/api/audit", cookie=self.cookie)
        self.assertEqual(status, 200, result)
        self.assertEqual(result["entries"], [])
        self.assertTrue(result["integrity"]["valid"])
        self.assertEqual(result["integrity"]["tenant_id"], "tenant-demo")

    def test_password_rotation_keeps_the_current_session_and_revokes_others(self) -> None:
        self.login("analyst", "ChangeMe-Analyst-8421")
        current_cookie = self.cookie
        current_csrf = self.csrf
        self.login("analyst", "ChangeMe-Analyst-8421")
        other_cookie = self.cookie
        status, _, result = self.call("/api/account/password", "POST", {
            "current_password": "ChangeMe-Analyst-8421",
            "new_password": "Analyst-Rotated-Passphrase-2049",
        }, cookie=current_cookie, csrf=current_csrf)
        self.assertEqual(status, 200, result)
        self.assertEqual(result["other_sessions_revoked"], 1)
        current_status, _, current = self.call("/api/session", cookie=current_cookie)
        other_status, _, other = self.call("/api/session", cookie=other_cookie)
        self.assertEqual(current_status, 200)
        self.assertTrue(current["authenticated"])
        self.assertEqual(other_status, 200)
        self.assertFalse(other["authenticated"])
        old_password, _, _ = self.call("/api/login", "POST", {
            "tenant_id": "tenant-demo", "username": "analyst",
            "password": "ChangeMe-Analyst-8421",
        })
        self.assertEqual(old_password, 401)
        new_password, _, rotated = self.call("/api/login", "POST", {
            "tenant_id": "tenant-demo", "username": "analyst",
            "password": "Analyst-Rotated-Passphrase-2049",
        })
        self.assertEqual(new_password, 200, rotated)

    def test_password_rotation_rejects_wrong_or_reused_credentials(self) -> None:
        self.login("viewer", "ChangeMe-Viewer-8421")
        denied, _, error = self.call("/api/account/password", "POST", {
            "current_password": "incorrect-current-password",
            "new_password": "Another-long-password-2048",
        }, cookie=self.cookie, csrf=self.csrf)
        self.assertEqual(denied, 401)
        self.assertIn("current password", error["error"])
        unchanged, _, error = self.call("/api/account/password", "POST", {
            "current_password": "ChangeMe-Viewer-8421",
            "new_password": "ChangeMe-Viewer-8421",
        }, cookie=self.cookie, csrf=self.csrf)
        self.assertEqual(unchanged, 400)
        self.assertIn("differ", error["error"])


if __name__ == "__main__":
    unittest.main()
