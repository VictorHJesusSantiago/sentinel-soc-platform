"""Small WSGI HTTP and JSON API with session, CSRF, and tenant guards."""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import logging
import threading
import time
from email.message import Message
from http import cookies
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlsplit

from . import cases, connectors, dashboard, intel, ingestion, playbooks, reporting, rules
from .audit import list_audit, record_audit, safe_request_id
from .audit_chain import verify_audit_chain
from .config import Settings
from .identity import (
    AuthenticationError, AuthorizationError, Principal, authenticate, login, logout,
    change_password, require_role,
)
from .service import SentinelService
from .storage import database, transaction
from .util import new_id
from .validation import ValidationError, parse_json_bytes


LOGGER = logging.getLogger("sentinel_soc.http")
COOKIE_NAME = "sentinel_session"
INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark light">
  <title>Sentinel SOC Platform</title>
  <link rel="stylesheet" href="/assets/styles.css">
  <script defer src="/assets/app.js"></script>
</head>
<body>
  <header class="topbar">
    <a class="brand" href="/" aria-label="Sentinel SOC home"><span class="brand-mark">S</span>
      <span><strong>Sentinel</strong><small>Security Operations</small></span></a>
    <div id="identity" class="identity" aria-live="polite">Signed out</div>
    <button id="logout" class="button secondary hidden" type="button">Sign out</button>
  </header>
  <main class="layout">
    <section id="login-panel" class="panel login-panel" aria-labelledby="login-title">
      <div class="eyebrow">Local defensive operations</div>
      <h1 id="login-title">Analyst workspace</h1>
      <p>Review synthetic alerts, preserve evidence, and coordinate safe response.</p>
      <form id="login-form">
        <label>Organization <input name="tenant_id" value="tenant-demo" autocomplete="organization" required></label>
        <label>Username <input name="username" autocomplete="username" required></label>
        <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
        <button class="button primary" type="submit">Sign in</button>
      </form>
      <p class="muted">Synthetic demo accounts and passwords are listed in the README.</p>
    </section>
    <section id="workspace" class="hidden" aria-label="Security operations workspace">
      <div class="hero-row">
        <div><div class="eyebrow">Operations overview</div><h1>Security queue</h1>
          <p>Tenant-isolated event monitoring and response coordination.</p></div>
        <button id="run-demo" class="button primary" type="button">Run synthetic simulation</button>
      </div>
      <div id="notice" role="status" class="notice hidden"></div>
      <div id="metrics" class="metric-grid" aria-label="Operational metrics"></div>
      <section class="panel" aria-labelledby="sla-title"><div class="section-heading"><div><div class="eyebrow">Response objectives</div>
        <h2 id="sla-title">Triage targets</h2></div><span class="muted">Critical 15m · High 60m · Medium 4h · Low 24h</span></div>
        <div id="sla-queue" class="sla-grid" aria-live="polite"></div></section>
      <div class="content-grid">
        <section class="panel span-two"><div class="section-heading"><div><div class="eyebrow">Detection queue</div>
          <h2>Alerts</h2></div><button id="refresh-alerts" class="button secondary">Refresh</button></div>
          <div id="alerts" class="queue" aria-live="polite"></div></section>
        <section class="panel"><div class="eyebrow">Ingestion</div><h2>Event sources</h2>
          <div id="sources" class="source-list"></div><h3>Recent actors</h3>
          <div id="actors" class="source-list"></div>
          <div id="audit-panel" class="audit-panel hidden" aria-labelledby="audit-title">
            <div class="section-heading"><h3 id="audit-title">Audit integrity</h3>
              <span id="audit-chain-status" class="audit-state">Not checked</span></div>
            <div id="audit-entries" class="audit-list" aria-live="polite"></div>
          </div></section>
        <section class="panel span-two"><div class="section-heading"><div><div class="eyebrow">Case management</div>
          <h2>Investigations</h2></div><span id="case-count" class="pill">0 open</span></div>
          <div id="cases" class="case-list"></div></section>
        <section class="panel"><div class="eyebrow">Local intelligence</div><h2>Threat indicators</h2>
          <p>Import a reviewed JSON feed under your tenant boundary.</p>
          <form id="intel-form"><label>JSON feed<textarea name="feed" rows="7">{"source":"analyst-review","indicators":[{"indicator_type":"ipv4","value":"198.51.100.44","confidence":70,"description":"Synthetic reserved address"}]}</textarea></label>
            <button class="button secondary" type="submit">Import indicators</button></form>
          <div id="intel-list" class="source-list"></div></section>
        <section class="panel"><div class="eyebrow">Account protection</div><h2>Change password</h2>
          <form id="password-form"><label>Current password <input name="current_password" type="password" autocomplete="current-password" required></label>
            <label>New password, at least 12 characters <input name="new_password" type="password" autocomplete="new-password" minlength="12" required></label>
            <button class="button secondary" type="submit">Update password</button></form>
          <p class="muted">Other sessions for this account are revoked after a successful change.</p></section>
      </div>
      <section id="case-workbench" class="panel hidden" aria-labelledby="case-title">
        <div class="section-heading"><div><div class="eyebrow">Evidence and response</div><h2 id="case-title">Case workbench</h2></div>
          <div class="action-row"><button id="export-case-report" class="button secondary" type="button">Export report</button>
            <button id="close-case" class="button danger" type="button">Resolve case</button></div></div>
        <div id="case-meta" class="case-meta"></div><div id="timeline" class="timeline"></div>
        <div class="workbench-grid">
          <form id="comment-form"><label>Analyst note<textarea name="body" rows="4" required></textarea></label>
            <button class="button secondary" type="submit">Add note</button></form>
          <div><label>Assign to <select id="assignee"></select></label>
            <button id="assign-case" class="button secondary" type="button">Assign</button>
            <label class="file-label">Attach text evidence <input id="attachment" type="file" accept=".txt,.json,.csv,text/plain,application/json,text/csv"></label></div>
          <div><label>Defensive playbook <select id="playbook"></select></label>
            <button id="run-playbook" class="button primary" type="button">Simulate playbook</button>
            <p class="muted">Simulation records a plan and does not change external systems.</p></div>
        </div>
      </section>
      <footer><span>Sentinel SOC · Synthetic data only</span><span id="quality"></span></footer>
    </section>
  </main>
</body>
</html>"""


class SentinelApplication:
    """WSGI application that keeps authentication and organization context explicit."""

    def __init__(self, service: SentinelService):
        self.service = service
        self.settings = service.settings
        self._login_attempts: dict[str, tuple[int, float]] = {}
        self._login_lock = threading.Lock()

    def __call__(self, environ: dict[str, Any], start_response: Callable[..., Any]) -> list[bytes]:
        request_id = safe_request_id(environ.get("HTTP_X_REQUEST_ID"), new_id("req"))
        method = str(environ.get("REQUEST_METHOD", "GET")).upper()
        raw_path = str(environ.get("PATH_INFO", "/"))
        try:
            path = _safe_path(raw_path)
            if not _valid_host(environ.get("HTTP_HOST", ""), self.settings):
                return self._respond(start_response, 400, {"error": "invalid host header"}, request_id)
            if method == "GET" and path in {"/", "/index.html"}:
                return self._respond(start_response, 200, INDEX_HTML, request_id, "text/html; charset=utf-8")
            if method == "GET" and path in {"/assets/app.js", "/assets/styles.css"}:
                return self._asset(path, start_response, request_id)
            body = self._read_body(environ, method)
            payload = self._json_body(body, environ) if body else {}
            token = _cookie_value(environ.get("HTTP_COOKIE", ""), COOKIE_NAME)
            with database(self.settings.database) as connection:
                principal = authenticate(connection, token)
                if path == "/api/health" and method == "GET":
                    return self._respond(start_response, 200, {"status": "ok", "service": "sentinel-soc"}, request_id)
                if path == "/api/session" and method == "GET":
                    session = _principal_view(principal)
                    return self._respond(start_response, 200, session, request_id)
                if path == "/api/login" and method == "POST":
                    return self._login(connection, payload, environ, start_response, request_id)
                if principal is None:
                    raise AuthenticationError("sign in is required")
                if method not in {"GET", "HEAD", "OPTIONS"}:
                    self._verify_csrf(environ, payload, principal)
                response, status, content_type, extra_headers = self._dispatch(
                    connection, principal, method, path, payload, body, request_id,
                    token, environ.get("QUERY_STRING", ""),
                )
                return self._respond(start_response, status, response, request_id,
                                      content_type, extra_headers)
        except AuthenticationError as error:
            return self._respond(start_response, 401, {"error": str(error)}, request_id)
        except AuthorizationError as error:
            return self._respond(start_response, 403, {"error": str(error)}, request_id)
        except LookupError as error:
            return self._respond(start_response, 404, {"error": str(error)}, request_id)
        except ValidationError as error:
            return self._respond(start_response, 400, {"error": str(error)}, request_id)
        except ingestion.IngestionLimitError as error:
            return self._respond(start_response, 429, {"error": str(error)}, request_id)
        except sqlite3.IntegrityError:
            return self._respond(start_response, 409, {"error": "request conflicts with existing data"}, request_id)
        except (ValueError, TypeError) as error:
            return self._respond(start_response, 400, {"error": str(error)[:240]}, request_id)
        except Exception:
            LOGGER.exception("request failed request_id=%s path=%s", request_id, raw_path[:120])
            return self._respond(start_response, 500, {"error": "internal server error",
                                                        "request_id": request_id}, request_id)

    def _dispatch(self, connection: Any, principal: Principal, method: str, path: str,
                  payload: Any, raw_body: bytes, request_id: str, token: str | None,
                  query_string: str) -> tuple[Any, int, str, list[tuple[str, str]]]:
        if method == "POST" and path == "/api/logout":
            logout(connection, token)
            return {"signed_out": True}, 200, "application/json; charset=utf-8", [
                ("Set-Cookie", _expired_cookie(self.settings.cookie_secure))
            ]
        if method == "POST" and path == "/api/account/password":
            with transaction(connection):
                result = change_password(
                    connection, principal, payload.get("current_password"),
                    payload.get("new_password"), token or "", request_id,
                )
            return result, 200, "application/json; charset=utf-8", []
        if method == "GET" and path == "/api/dashboard":
            return self.service.overview(principal), 200, "application/json; charset=utf-8", []
        if method == "POST" and path == "/api/simulator/run":
            return self.service.run_demo(principal, request_id), 200, "application/json; charset=utf-8", []
        if method == "POST" and path == "/api/events":
            data = payload.get("events") if isinstance(payload, dict) else None
            return self.service.ingest(principal, data, request_id), 202, "application/json; charset=utf-8", []
        if method == "GET" and path == "/api/events":
            require_role(principal, "viewer")
            filters = _query_filters(query_string)
            return {"events": self._events(connection, principal, filters)}, 200, "application/json; charset=utf-8", []
        if method == "GET" and path.startswith("/api/events/"):
            require_role(principal, "viewer")
            event_id = _path_id(path, "/api/events/")
            result = ingestion.event_detail(connection, principal.tenant_id, event_id)
            if result is None:
                raise LookupError("event was not found")
            return result, 200, "application/json; charset=utf-8", []
        if method == "GET" and path == "/api/alerts":
            require_role(principal, "viewer")
            return {"alerts": cases.list_alerts(connection, principal.tenant_id)}, 200, "application/json; charset=utf-8", []
        if path.startswith("/api/alerts/"):
            return self._alert_route(connection, principal, method, path, payload, request_id)
        if method == "GET" and path == "/api/cases":
            require_role(principal, "viewer")
            return {"cases": cases.list_cases(connection, principal.tenant_id)}, 200, "application/json; charset=utf-8", []
        if method == "POST" and path == "/api/cases":
            result = cases.create_case(connection, principal, payload.get("title"),
                payload.get("summary"), payload.get("priority", "medium"), request_id)
            return result, 201, "application/json; charset=utf-8", []
        if path.startswith("/api/cases/"):
            return self._case_route(connection, principal, method, path, payload, request_id)
        if method == "GET" and path == "/api/rules":
            require_role(principal, "viewer")
            return {"rules": rules.list_rules(connection, principal.tenant_id)}, 200, "application/json; charset=utf-8", []
        if method == "GET" and path == "/api/connectors":
            require_role(principal, "viewer")
            return {"connectors": connectors.list_connectors(connection, principal.tenant_id),
                    "catalog": connectors.connector_catalog()}, 200, "application/json; charset=utf-8", []
        if method == "POST" and path == "/api/connectors":
            with transaction(connection):
                result = connectors.register_connector(
                    connection, principal, payload.get("name"), payload.get("kind"), request_id
                )
            return result, 201, "application/json; charset=utf-8", []
        if path.startswith("/api/connectors/") and method == "POST":
            return self._connector_route(connection, principal, path, payload, raw_body, request_id)
        if method == "POST" and path.startswith("/api/rules/") and path.endswith("/versions"):
            rule_id = _path_id(path, "/api/rules/", "/versions")
            with transaction(connection):
                result = rules.version_rule(connection, principal.tenant_id, principal, rule_id, payload)
            return result, 201, "application/json; charset=utf-8", []
        if method == "GET" and path == "/api/threat-intel":
            require_role(principal, "analyst")
            return {"indicators": intel.all_indicators(connection, principal.tenant_id)}, 200, "application/json; charset=utf-8", []
        if method == "POST" and path == "/api/threat-intel/import":
            return self.service.import_intel(principal, payload, request_id), 201, "application/json; charset=utf-8", []
        if method == "POST" and path == "/api/threat-intel/import.csv":
            try:
                text = raw_body.decode("utf-8", errors="strict")
            except UnicodeDecodeError as error:
                raise ValidationError("CSV feed must be valid UTF-8") from error
            return self.service.import_intel_csv(principal, text, request_id), 201, "application/json; charset=utf-8", []
        if method == "GET" and path == "/api/playbooks":
            require_role(principal, "viewer")
            return {"playbooks": playbooks.available_playbooks()}, 200, "application/json; charset=utf-8", []
        if method == "GET" and path == "/api/users":
            require_role(principal, "analyst")
            return {"users": cases.list_tenant_users(connection, principal.tenant_id)}, 200, "application/json; charset=utf-8", []
        if method == "GET" and path == "/api/audit":
            require_role(principal, "analyst")
            return {"entries": list_audit(connection, principal.tenant_id),
                    "integrity": verify_audit_chain(connection, principal.tenant_id)}, \
                200, "application/json; charset=utf-8", []
        if method == "GET" and path == "/api/metrics":
            require_role(principal, "analyst")
            return dashboard.dashboard_metrics(connection, principal.tenant_id), 200, "application/json; charset=utf-8", []
        return {"error": "route not found"}, 404, "application/json; charset=utf-8", []

    def _alert_route(self, connection: Any, principal: Principal, method: str, path: str,
                     payload: Any, request_id: str) -> tuple[Any, int, str, list[tuple[str, str]]]:
        suffix = path[len("/api/alerts/"):]
        if suffix.endswith("/triage") and method == "POST":
            alert_id = suffix[:-len("/triage")].strip("/")
            with transaction(connection):
                result = cases.triage_alert(connection, principal, alert_id, payload.get("status"), request_id)
            return result, 200, "application/json; charset=utf-8", []
        if suffix.endswith("/cases") and method == "POST":
            alert_id = suffix[:-len("/cases")].strip("/")
            with transaction(connection):
                alert = cases.alert_detail(connection, principal.tenant_id, alert_id)
                if alert is None:
                    raise LookupError("alert was not found")
                priority = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium",
                            "LOW": "low", "INFO": "low"}[alert["severity"]]
                result = cases.create_case(
                    connection, principal, f"Investigation: {alert['title']}",
                    f"Review detection {alert['id']} and validate its linked evidence.",
                    priority, request_id, alert_id,
                )
            return result, 201, "application/json; charset=utf-8", []
        if method == "GET" and "/" not in suffix:
            result = cases.alert_detail(connection, principal.tenant_id, suffix)
            if result is None:
                raise LookupError("alert was not found")
            return result, 200, "application/json; charset=utf-8", []
        return {"error": "alert route not found"}, 404, "application/json; charset=utf-8", []

    def _connector_route(self, connection: Any, principal: Principal, path: str,
                         payload: Any, raw_body: bytes, request_id: str) -> tuple[Any, int, str, list[tuple[str, str]]]:
        suffix = path[len("/api/connectors/"):]
        if suffix.endswith("/disable"):
            connector_id = suffix[:-len("/disable")].strip("/")
            with transaction(connection):
                result = connectors.disable_connector(connection, principal, connector_id, request_id)
            return result, 200, "application/json; charset=utf-8", []
        if suffix.endswith("/ingest-jsonl"):
            connector_id = suffix[:-len("/ingest-jsonl")].strip("/")
            try:
                text = raw_body.decode("utf-8", errors="strict")
            except UnicodeDecodeError as error:
                raise ValidationError("connector feed must be valid UTF-8") from error
            with transaction(connection):
                result = connectors.ingest_jsonl_from_connector(
                    connection, principal, connector_id, text, request_id,
                    self.settings.max_events_per_batch,
                    self.settings.ingest_events_per_minute,
                )
            return result, 202, "application/json; charset=utf-8", []
        if suffix.endswith("/ingest"):
            connector_id = suffix[:-len("/ingest")].strip("/")
            records = payload.get("records", payload.get("events")) if isinstance(payload, dict) else None
            with transaction(connection):
                result = connectors.ingest_from_connector(
                    connection, principal, connector_id, records, request_id,
                    self.settings.max_events_per_batch,
                    self.settings.ingest_events_per_minute,
                )
            return result, 202, "application/json; charset=utf-8", []
        return {"error": "connector route not found"}, 404, "application/json; charset=utf-8", []

    def _case_route(self, connection: Any, principal: Principal, method: str, path: str,
                    payload: Any, request_id: str) -> tuple[Any, int, str, list[tuple[str, str]]]:
        suffix = path[len("/api/cases/"):]
        parts = [part for part in suffix.split("/") if part]
        if not parts:
            return {"error": "case id is required"}, 404, "application/json; charset=utf-8", []
        case_id = unquote(parts[0])
        if len(parts) == 2 and parts[1] == "report" and method == "GET":
            require_role(principal, "analyst")
            with transaction(connection):
                report = reporting.build_case_report(connection, principal.tenant_id, case_id)
                if report is None:
                    raise LookupError("case was not found")
                reporting.serialize_case_report(report)
                record_audit(
                    connection, principal, principal.tenant_id, "case.report.exported",
                    "case", case_id, request_id,
                    {"digest": report["report_integrity"]["digest"],
                     "collection_status": report["collection_status"]},
                )
            headers = [("Content-Disposition", 'attachment; filename="case-report.json"')]
            return report, 200, "application/json; charset=utf-8", headers
        if len(parts) == 1 and method == "GET":
            require_role(principal, "viewer")
            result = cases.case_detail(connection, principal.tenant_id, case_id)
            if result is None:
                raise LookupError("case was not found")
            result["playbook_runs"] = playbooks.playbook_history(connection, principal.tenant_id, case_id)
            return result, 200, "application/json; charset=utf-8", []
        if len(parts) == 2 and method == "POST":
            operation = parts[1]
            with transaction(connection):
                if operation == "assign":
                    result = cases.assign_case(connection, principal, case_id,
                                               payload.get("assignee_id"), request_id)
                elif operation == "comments":
                    result = cases.add_comment(connection, principal, case_id,
                                               payload.get("body"), request_id)
                elif operation == "status":
                    result = cases.transition_case(connection, principal, case_id,
                                                   payload.get("status"), request_id)
                elif operation == "playbooks":
                    result = playbooks.execute_simulation(connection, principal, case_id,
                        payload.get("playbook_id"), request_id)
                elif operation == "attachments":
                    result = self._create_attachment(connection, principal, case_id, payload, request_id)
                else:
                    return {"error": "case action route not found"}, 404, "application/json; charset=utf-8", []
            status = 201 if operation in {"comments", "playbooks", "attachments"} else 200
            return result, status, "application/json; charset=utf-8", []
        if len(parts) == 3 and parts[1] == "attachments" and method == "GET":
            require_role(principal, "viewer")
            attachment = cases.get_attachment(connection, principal.tenant_id, parts[2])
            if attachment is None or attachment["case_id"] != case_id:
                raise LookupError("attachment was not found")
            data = attachment.pop("content")
            headers = [("Content-Disposition", f"attachment; filename=\"{attachment['filename']}\""),
                       ("X-Content-Type-Options", "nosniff")]
            return data, 200, attachment["media_type"], headers
        return {"error": "case route not found"}, 404, "application/json; charset=utf-8", []

    def _create_attachment(self, connection: Any, principal: Principal, case_id: str,
                           payload: Any, request_id: str) -> dict[str, Any]:
        raw = payload.get("content_base64")
        if not isinstance(raw, str) or len(raw) > self.settings.max_attachment_bytes * 2:
            raise ValidationError("content_base64 is missing or exceeds the attachment limit")
        try:
            content = base64.b64decode(raw, validate=True)
        except (binascii.Error, ValueError) as error:
            raise ValidationError("content_base64 is malformed") from error
        return cases.add_attachment(connection, principal, case_id, payload.get("filename"),
                                    content, self.settings.max_attachment_bytes, request_id)

    def _login(self, connection: Any, payload: Any, environ: dict[str, Any],
               start_response: Callable[..., Any], request_id: str) -> list[bytes]:
        remote = str(environ.get("REMOTE_ADDR", "unknown"))[:80]
        if not self._login_permitted(remote):
            raise AuthenticationError("login temporarily rate limited")
        if not isinstance(payload, dict):
            raise ValidationError("login body must be a JSON object")
        tenant_id = payload.get("tenant_id", "tenant-demo")
        username = payload.get("username", "")
        password = payload.get("password", "")
        if not isinstance(tenant_id, str) or len(tenant_id) > 80:
            raise ValidationError("tenant_id is invalid")
        if not isinstance(password, str) or len(password) > 256:
            password = ""
        try:
            with transaction(connection):
                token, principal = login(connection, tenant_id, username, password, self.settings)
        except AuthenticationError:
            self._record_login_failure(remote)
            raise
        self._clear_login_failures(remote)
        response = _principal_view(principal)
        response["csrf_token"] = principal.csrf_token
        return self._respond(start_response, 200, response, request_id,
                             extra_headers=[("Set-Cookie", _session_cookie(
                                 token, self.settings.session_hours, self.settings.cookie_secure))])

    def _login_permitted(self, remote: str) -> bool:
        with self._login_lock:
            entry = self._login_attempts.get(remote)
            now = time.monotonic()
            if len(self._login_attempts) > 1024:
                self._login_attempts = {
                    address: state for address, state in self._login_attempts.items()
                    if state[1] > now
                }
            if entry is None or entry[1] <= now:
                self._login_attempts[remote] = (0, now + 60)
                return True
            return entry[0] < 8

    def _record_login_failure(self, remote: str) -> None:
        with self._login_lock:
            count, reset = self._login_attempts.get(remote, (0, time.monotonic() + 60))
            self._login_attempts[remote] = (count + 1, reset)

    def _clear_login_failures(self, remote: str) -> None:
        with self._login_lock:
            self._login_attempts.pop(remote, None)

    def _verify_csrf(self, environ: dict[str, Any], payload: Any, principal: Principal) -> None:
        submitted = environ.get("HTTP_X_CSRF_TOKEN")
        if not submitted and isinstance(payload, dict):
            submitted = payload.get("csrf_token")
        if not isinstance(submitted, str) or not hmac.compare_digest(submitted, principal.csrf_token):
            raise AuthorizationError("a valid CSRF token is required")

    def _read_body(self, environ: dict[str, Any], method: str) -> bytes:
        raw_length = environ.get("CONTENT_LENGTH") or "0"
        if not str(raw_length).isdigit():
            raise ValidationError("Content-Length must be a valid non-negative integer")
        length = int(raw_length)
        if length > self.settings.max_body_bytes:
            raise ValidationError("request body exceeds the configured size limit")
        if method in {"POST", "PUT", "PATCH"} and length == 0:
            return b""
        stream = environ.get("wsgi.input")
        data = stream.read(length) if stream is not None and length else b""
        if len(data) != length:
            raise ValidationError("request body ended before Content-Length")
        return data

    def _json_body(self, body: bytes, environ: dict[str, Any]) -> Any:
        content_type = str(environ.get("CONTENT_TYPE", "")).split(";", 1)[0].strip().lower()
        if content_type in {"application/json", "application/merge-patch+json"}:
            return parse_json_bytes(body, self.settings.max_body_bytes)
        if content_type in {"text/csv", "text/plain", "application/x-ndjson"}:
            return {}
        raise ValidationError("Content-Type must be application/json or text/csv")

    def _asset(self, path: str, start_response: Callable[..., Any], request_id: str) -> list[bytes]:
        filename = "app.js" if path.endswith("app.js") else "styles.css"
        asset_path = (Path(__file__).resolve().parent / "static" / filename).resolve()
        asset_root = (Path(__file__).resolve().parent / "static").resolve()
        if asset_path.parent != asset_root or not asset_path.is_file():
            return self._respond(start_response, 404, {"error": "asset not found"}, request_id)
        data = asset_path.read_bytes()
        return self._respond(start_response, 200, data, request_id,
                             "application/javascript; charset=utf-8" if filename.endswith(".js")
                             else "text/css; charset=utf-8")

    def _events(self, connection: Any, principal: Principal, filters: dict[str, str]) -> list[dict[str, Any]]:
        return ingestion.event_search(connection, principal.tenant_id, filters)

    def _respond(self, start_response: Callable[..., Any], status: int, body: Any,
                 request_id: str, content_type: str = "application/json; charset=utf-8",
                 extra_headers: list[tuple[str, str]] | None = None) -> list[bytes]:
        if isinstance(body, bytes):
            data = body
        elif content_type.startswith("application/json"):
            data = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        else:
            data = str(body).encode("utf-8")
        labels = {200: "OK", 201: "Created", 202: "Accepted", 400: "Bad Request",
                  401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 409: "Conflict",
                  429: "Too Many Requests", 500: "Internal Server Error"}
        headers = [
            ("Content-Type", content_type),
            ("Content-Length", str(len(data))),
            ("Cache-Control", "no-store"),
            ("X-Request-ID", request_id),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            ("X-Frame-Options", "DENY"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"),
            ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
        ]
        headers.extend(extra_headers or [])
        start_response(f"{status} {labels.get(status, 'OK')}", headers)
        return [data]


def create_application(service: SentinelService) -> SentinelApplication:
    return SentinelApplication(service)


def _safe_path(path: str) -> str:
    decoded = unquote(path)
    if "\x00" in decoded or "\\" in decoded or any(part == ".." for part in decoded.split("/")):
        raise ValidationError("request path is invalid")
    return decoded


def _valid_host(raw_host: str, settings: Settings) -> bool:
    if not raw_host or len(raw_host) > 300 or any(char in raw_host for char in "\r\n ,"):
        return False
    if raw_host.startswith("["):
        if "]" not in raw_host:
            return False
        host, remainder = raw_host[1:].split("]", 1)
        if remainder and (not remainder.startswith(":") or not remainder[1:].isdigit()):
            return False
    elif raw_host.count(":") == 1:
        host, port = raw_host.rsplit(":", 1)
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            return False
    else:
        host = raw_host
    normalized = host.strip("[]").lower()
    return normalized in set(settings.trusted_hosts)


def _cookie_value(header: str, name: str) -> str | None:
    parsed = cookies.SimpleCookie()
    try:
        parsed.load(header)
    except cookies.CookieError:
        return None
    morsel = parsed.get(name)
    return morsel.value if morsel else None


def _session_cookie(token: str, hours: int, secure: bool) -> str:
    attributes = [f"{COOKIE_NAME}={token}", "Path=/", f"Max-Age={hours * 3600}",
                  "HttpOnly", "SameSite=Strict"]
    if secure:
        attributes.append("Secure")
    return "; ".join(attributes)


def _expired_cookie(secure: bool) -> str:
    suffix = "; Secure" if secure else ""
    return f"{COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict{suffix}"


def _principal_view(principal: Principal | None) -> dict[str, Any]:
    if principal is None:
        return {"authenticated": False}
    return {"authenticated": True, "id": principal.id, "tenant_id": principal.tenant_id,
            "username": principal.username, "role": principal.role,
            "csrf_token": principal.csrf_token}


def _path_id(path: str, prefix: str, suffix: str = "") -> str:
    if not path.startswith(prefix) or not path.endswith(suffix):
        raise ValidationError("resource path is malformed")
    result = path[len(prefix):len(path) - len(suffix) if suffix else None].strip("/")
    if not result or "/" in result:
        raise ValidationError("resource identifier is malformed")
    return unquote(result)


def _query_filters(environ_query: str | None) -> dict[str, str]:
    if not environ_query:
        return {}
    raw = parse_qs(environ_query, keep_blank_values=False, max_num_fields=20)
    permitted = {"event_type", "actor", "severity", "outcome", "since"}
    return {key: values[0][:160] for key, values in raw.items()
            if key in permitted and values}
