"use strict";

const state = {
  csrf: "",
  principal: null,
  currentCase: null,
  users: [],
  playbooks: [],
};

const byId = (identifier) => document.getElementById(identifier);

function node(tag, className = "", text = "") {
  const item = document.createElement(tag);
  if (className) item.className = className;
  if (text !== undefined && text !== null) item.textContent = String(text);
  return item;
}

function message(text, style = "info") {
  const target = byId("notice");
  target.textContent = text;
  target.className = `notice ${style}`;
  target.classList.remove("hidden");
  window.setTimeout(() => target.classList.add("hidden"), 9000);
}

async function api(path, options = {}) {
  const method = options.method || "GET";
  const headers = new Headers(options.headers || {});
  let body = options.body;
  if (body !== undefined && !(body instanceof Blob) && !(body instanceof FormData)) {
    headers.set("Content-Type", "application/json");
    body = JSON.stringify(body);
  }
  if (!new Set(["GET", "HEAD", "OPTIONS"]).has(method) && state.csrf) {
    headers.set("X-CSRF-Token", state.csrf);
  }
  const response = await fetch(path, {
    method,
    headers,
    body,
    credentials: "same-origin",
    cache: "no-store",
  });
  const contentType = response.headers.get("content-type") || "";
  const result = contentType.includes("application/json") ? await response.json() : await response.text();
  if (!response.ok) {
    const reason = result && result.error ? result.error : `Request failed (${response.status})`;
    throw new Error(reason);
  }
  return result;
}

function showIdentity(principal) {
  state.principal = principal;
  state.csrf = principal ? principal.csrf_token || state.csrf : "";
  byId("identity").textContent = principal
    ? `${principal.username} · ${principal.role} · ${principal.tenant_id}`
    : "Signed out";
  byId("login-panel").classList.toggle("hidden", Boolean(principal));
  byId("workspace").classList.toggle("hidden", !principal);
  byId("logout").classList.toggle("hidden", !principal);
  const roleRank = principal ? ({ viewer: 0, analyst: 1, responder: 2, tenant_admin: 3 }[principal.role] || 0) : 0;
  byId("run-demo").classList.toggle("hidden", roleRank < 1);
  byId("intel-form").classList.toggle("hidden", roleRank < 3);
  byId("assign-case").classList.toggle("hidden", roleRank < 1);
  byId("run-playbook").classList.toggle("hidden", roleRank < 2);
  byId("close-case").classList.toggle("hidden", roleRank < 2);
  byId("comment-form").classList.toggle("hidden", roleRank < 1);
  byId("attachment").parentElement.classList.toggle("hidden", roleRank < 2);
  byId("audit-panel").classList.toggle("hidden", roleRank < 1);
  byId("export-case-report").classList.toggle("hidden", roleRank < 1);
}

function addMetric(label, value, accent = "") {
  const card = node("article", `metric-card ${accent}`);
  card.append(node("span", "metric-label", label));
  card.append(node("strong", "metric-value", value));
  byId("metrics").append(card);
}

function renderMetrics(overview) {
  const root = byId("metrics");
  root.replaceChildren();
  const counts = overview.metrics.counts;
  addMetric("Open alerts", counts.alerts_open, "metric-alert");
  addMetric("Open cases", counts.cases_open, "metric-case");
  addMetric("Events stored", counts.events_total, "metric-event");
  addMetric("Unassigned cases", counts.cases_unassigned, "metric-waiting");
  addMetric("Threat indicators", counts.indicators_total, "metric-intel");
  addMetric("Triage target breaches", overview.response_sla.breached, "metric-alert");
  const quality = overview.detection_quality;
  byId("quality").textContent = `Analyst-labelled false positives: ${quality.false_positives} / ${quality.alerts_total}`;
}

function renderSources(rows) {
  const root = byId("sources");
  root.replaceChildren();
  for (const source of rows) {
    const item = node("div", "source-row");
    const title = node("strong", "", source.name);
    const info = node("span", "muted", `${source.event_count} events · ${source.last_event || "waiting for first event"}`);
    const status = node("span", `source-health source-${source.health || "waiting"}`,
      source.health || (source.enabled ? "waiting" : "disabled"));
    item.append(title, info, status);
    root.append(item);
  }
}

function renderSla(alerts) {
  const root = byId("sla-queue");
  root.replaceChildren();
  const breached = alerts.filter((item) => item.breached);
  const visible = breached.length ? breached : alerts.slice(0, 4);
  for (const alert of visible) {
    const card = node("article", `sla-item ${alert.breached ? "sla-breach" : ""}`);
    card.append(node("strong", "", alert.title));
    card.append(node("span", "muted", `${alert.severity} · ${alert.age_minutes}m elapsed · target ${alert.target_minutes}m`));
    card.append(node("span", alert.breached ? "sla-state breached" : "sla-state on-target",
      alert.breached ? "Target breached" : "Within target"));
    root.append(card);
  }
  if (!visible.length) root.append(node("p", "empty-state", "No open alerts are waiting for triage."));
}

function renderActors(rows) {
  const root = byId("actors");
  root.replaceChildren();
  for (const actor of rows) {
    root.append(node("div", "actor-row", `${actor.actor} · ${actor.event_count} events`));
  }
  if (!rows.length) root.append(node("p", "muted", "No events in the last 24 hours."));
}

async function renderAudit() {
  const root = byId("audit-entries");
  const status = byId("audit-chain-status");
  root.replaceChildren();
  const roleRank = state.principal
    ? ({ viewer: 0, analyst: 1, responder: 2, tenant_admin: 3 }[state.principal.role] || 0)
    : 0;
  if (roleRank < 1) return;
  try {
    const result = await api("/api/audit");
    const integrity = result.integrity;
    const healthy = Boolean(integrity && integrity.valid);
    status.textContent = healthy
      ? `Verified ${integrity.inspected} tenant entries`
      : `Integrity issue at row ${integrity && integrity.invalid_id || "unknown"}`;
    status.className = `audit-state ${healthy ? "audit-verified" : "audit-failed"}`;
    for (const entry of result.entries.slice(0, 8)) {
      const row = node("article", "audit-row");
      row.append(node("strong", "", `${entry.action} · ${entry.object_type} ${entry.object_id}`));
      row.append(node("span", "muted", `${entry.created_at} · request ${entry.request_id}`));
      if (typeof entry.entry_hash === "string") {
        row.append(node("code", "audit-hash", `SHA-256 ${entry.entry_hash.slice(0, 16)}…`));
      }
      root.append(row);
    }
    if (!result.entries.length) root.append(node("p", "muted", "No administrative actions are recorded yet."));
  } catch (error) {
    status.textContent = "Integrity could not be checked";
    status.className = "audit-state audit-failed";
    root.append(node("p", "muted", error.message));
  }
}

function renderAlerts(rows) {
  const root = byId("alerts");
  root.replaceChildren();
  for (const alert of rows) {
    const card = node("article", "queue-item");
    const head = node("div", "queue-head");
    const heading = node("div");
    heading.append(node("h3", "queue-title", alert.title));
    heading.append(node("p", "muted", `${alert.rule_name} · ${alert.first_seen}`));
    head.append(heading, node("span", `severity severity-${alert.severity.toLowerCase()}`, alert.severity));
    const summary = node("p", "queue-summary", alert.summary);
    const meta = node("p", "muted", `${alert.status.replaceAll("_", " ")} · ${alert.evidence_count} evidence events`);
    const actions = node("div", "action-row");
    actions.append(actionButton("Review", () => inspectAlert(alert.id), "button secondary"));
    const roleRank = ({ viewer: 0, analyst: 1, responder: 2, tenant_admin: 3 }[state.principal.role] || 0);
    if (roleRank >= 1 && alert.status === "new") {
      actions.append(actionButton("Mark triaged", () => changeAlert(alert.id, "triaged"), "button secondary"));
    }
    if (roleRank >= 1 && (alert.status === "new" || alert.status === "triaged")) {
      actions.append(actionButton("False positive", () => changeAlert(alert.id, "false_positive"), "button subtle"));
    }
    if (roleRank >= 1 && !alert.case_id) {
      actions.append(actionButton("Open case", () => openCase(alert.id), "button primary"));
    }
    card.append(head, summary, meta, actions);
    root.append(card);
  }
  if (!rows.length) root.append(node("p", "empty-state", "No alerts yet. Run the synthetic simulation to populate the queue."));
}

function renderCases(rows) {
  const root = byId("cases");
  root.replaceChildren();
  const open = rows.filter((item) => !["closed", "resolved"].includes(item.status)).length;
  byId("case-count").textContent = `${open} open`;
  for (const item of rows) {
    const button = node("button", "case-row", "");
    button.type = "button";
    const title = node("span", "case-row-title", item.title);
    const meta = node("span", "case-row-meta", `${item.priority} · ${item.status} · ${item.assignee || "unassigned"} · ${item.evidence_count} timeline entries`);
    button.append(title, meta);
    button.addEventListener("click", () => selectCase(item.id));
    root.append(button);
  }
  if (!rows.length) root.append(node("p", "empty-state", "No investigations are open."));
}

async function renderIntel() {
  const roleRank = state.principal
    ? ({ viewer: 0, analyst: 1, responder: 2, tenant_admin: 3 }[state.principal.role] || 0)
    : 0;
  const root = byId("intel-list");
  root.replaceChildren();
  if (roleRank < 1) {
    root.append(node("p", "muted", "Analyst role is required to view tenant threat intelligence."));
    return;
  }
  const result = await api("/api/threat-intel");
  root.replaceChildren();
  for (const indicator of result.indicators.slice(0, 12)) {
    const line = node("div", "indicator-row");
    line.append(node("strong", "", `${indicator.indicator_type}: ${indicator.value}`));
    line.append(node("span", "muted", `${indicator.confidence}% · ${indicator.source}`));
    root.append(line);
  }
}

async function refresh() {
  const overview = await api("/api/dashboard");
  renderMetrics(overview);
  renderSla(overview.response_sla.alerts);
  renderSources(overview.ingestion_health.sources);
  renderActors(overview.metrics.top_actors_24h);
  renderAlerts(overview.alerts);
  renderCases(overview.cases);
  await Promise.all([loadUsers(), loadPlaybooks(), renderIntel(), renderAudit()]);
}

async function loadUsers() {
  const roleRank = state.principal
    ? ({ viewer: 0, analyst: 1, responder: 2, tenant_admin: 3 }[state.principal.role] || 0)
    : 0;
  if (roleRank < 1) {
    state.users = [];
    fillSelect(byId("assignee"), []);
    return;
  }
  const result = await api("/api/users");
  state.users = result.users;
  fillSelect(byId("assignee"), state.users.filter((user) => user.active).map((user) => ({
    value: user.id,
    label: `${user.username} · ${user.role}`,
  })));
}

async function loadPlaybooks() {
  const result = await api("/api/playbooks");
  state.playbooks = result.playbooks;
  fillSelect(byId("playbook"), state.playbooks.map((book) => ({
    value: book.id,
    label: book.name,
  })));
}

function fillSelect(select, values) {
  const current = select.value;
  select.replaceChildren();
  for (const optionData of values) {
    const option = node("option", "", optionData.label);
    option.value = optionData.value;
    select.append(option);
  }
  if (values.some((item) => item.value === current)) select.value = current;
}

async function changeAlert(alertId, status) {
  try {
    await api(`/api/alerts/${encodeURIComponent(alertId)}/triage`, {
      method: "POST",
      body: { status },
    });
    message(status === "false_positive" ? "Alert labelled as a false positive." : "Alert triage recorded.");
    await refresh();
  } catch (error) {
    message(error.message, "error");
  }
}

async function inspectAlert(alertId) {
  try {
    const alert = await api(`/api/alerts/${encodeURIComponent(alertId)}`);
    const eventText = alert.events.map((event) => `${event.occurred_at} · ${event.event_type} · ${event.actor || "unknown"} · ${event.source_ip || "no source IP"}`).join("\n");
    message(`${alert.title}: ${alert.summary} Evidence: ${eventText || "No linked events"}`);
  } catch (error) {
    message(error.message, "error");
  }
}

async function openCase(alertId) {
  try {
    const result = await api(`/api/alerts/${encodeURIComponent(alertId)}/cases`, { method: "POST", body: {} });
    message(`Case ${result.id} opened from the alert.`);
    await refresh();
    await selectCase(result.id);
  } catch (error) {
    message(error.message, "error");
  }
}

async function selectCase(caseId) {
  try {
    const data = await api(`/api/cases/${encodeURIComponent(caseId)}`);
    state.currentCase = data;
    renderCase(data);
  } catch (error) {
    message(error.message, "error");
  }
}

function renderCase(data) {
  const panel = byId("case-workbench");
  panel.classList.remove("hidden");
  byId("case-title").textContent = data.title;
  byId("case-meta").textContent = `${data.status} · ${data.priority} priority · ${data.assignee || "unassigned"} · ${data.id}`;
  const timeline = byId("timeline");
  timeline.replaceChildren();
  for (const entry of data.timeline) {
    const item = node("article", "timeline-item");
    item.append(node("strong", "", entry.summary));
    item.append(node("span", "muted", `${entry.created_at} · ${entry.actor || "system"} · ${entry.kind}`));
    item.append(node("code", "evidence-json", JSON.stringify(entry.evidence)));
    timeline.append(item);
  }
  for (const comment of data.comments) {
    const item = node("article", "timeline-item comment-item");
    item.append(node("strong", "", `Analyst note · ${comment.author}`));
    item.append(node("span", "muted", comment.created_at));
    item.append(node("p", "", comment.body));
    timeline.append(item);
  }
  for (const attachment of data.attachments) {
    const link = node("a", "attachment-link", `${attachment.filename} · ${attachment.size} bytes · ${attachment.sha256.slice(0, 12)}`);
    link.href = `/api/cases/${encodeURIComponent(data.id)}/attachments/${encodeURIComponent(attachment.id)}`;
    timeline.append(link);
  }
  byId("close-case").disabled = ["resolved", "closed"].includes(data.status);
}

function actionButton(label, action, className) {
  const button = node("button", className, label);
  button.type = "button";
  button.addEventListener("click", action);
  return button;
}

async function submitLogin(event) {
  event.preventDefault();
  const data = Object.fromEntries(new FormData(event.currentTarget).entries());
  try {
    const result = await api("/api/login", { method: "POST", body: data });
    showIdentity(result);
    message(`Signed in as ${result.username}.`);
    await refresh();
  } catch (error) {
    message(error.message, "error");
  }
}

async function runDemo() {
  const button = byId("run-demo");
  button.disabled = true;
  try {
    const result = await api("/api/simulator/run", { method: "POST", body: {} });
    const intake = result.ingestion;
    const falsePositiveCount = result.false_positive_candidates.length;
    message(`Simulation completed: ${intake.accepted} events ingested, ${intake.duplicates} duplicates, ${result.alerts.length} alerts, ${falsePositiveCount} reviewable noise alert(s).`);
    await refresh();
  } catch (error) {
    message(error.message, "error");
  } finally {
    button.disabled = false;
  }
}

async function submitIntel(event) {
  event.preventDefault();
  const text = new FormData(event.currentTarget).get("feed");
  try {
    const payload = JSON.parse(String(text));
    const result = await api("/api/threat-intel/import", { method: "POST", body: payload });
    message(`${result.inserted} indicator(s) imported, ${result.duplicates} duplicate(s).`);
    await renderIntel();
  } catch (error) {
    message(error.message, "error");
  }
}

async function submitComment(event) {
  event.preventDefault();
  if (!state.currentCase) return message("Select a case first.", "error");
  const body = new FormData(event.currentTarget).get("body");
  try {
    await api(`/api/cases/${encodeURIComponent(state.currentCase.id)}/comments`, {
      method: "POST",
      body: { body },
    });
    event.currentTarget.reset();
    await selectCase(state.currentCase.id);
    await refresh();
    message("Analyst note added to the case timeline.");
  } catch (error) {
    message(error.message, "error");
  }
}

async function changePassword(event) {
  event.preventDefault();
  const values = Object.fromEntries(new FormData(event.currentTarget).entries());
  try {
    const result = await api("/api/account/password", { method: "POST", body: values });
    event.currentTarget.reset();
    message(`Password updated. ${result.other_sessions_revoked} other session(s) revoked.`);
  } catch (error) {
    message(error.message, "error");
  }
}

async function assignCase() {
  if (!state.currentCase) return message("Select a case first.", "error");
  try {
    await api(`/api/cases/${encodeURIComponent(state.currentCase.id)}/assign`, {
      method: "POST",
      body: { assignee_id: byId("assignee").value },
    });
    await selectCase(state.currentCase.id);
    await refresh();
    message("Case assignment recorded.");
  } catch (error) {
    message(error.message, "error");
  }
}

async function runPlaybook() {
  if (!state.currentCase) return message("Select a case first.", "error");
  try {
    const result = await api(`/api/cases/${encodeURIComponent(state.currentCase.id)}/playbooks`, {
      method: "POST",
      body: { playbook_id: byId("playbook").value },
    });
    await selectCase(state.currentCase.id);
    message(`${result.name || result.playbook_id} simulated. No external changes were made.`);
    await refresh();
  } catch (error) {
    message(error.message, "error");
  }
}

async function resolveCase() {
  if (!state.currentCase) return;
  try {
    await api(`/api/cases/${encodeURIComponent(state.currentCase.id)}/status`, {
      method: "POST",
      body: { status: "resolved" },
    });
    if (state.currentCase.alert_id) {
      await api(`/api/alerts/${encodeURIComponent(state.currentCase.alert_id)}/triage`, {
        method: "POST",
        body: { status: "closed" },
      });
    }
    await selectCase(state.currentCase.id);
    await refresh();
    message("Case resolved, linked alert closed, and evidence retained in the timeline.");
  } catch (error) {
    message(error.message, "error");
  }
}

async function exportCaseReport() {
  if (!state.currentCase) return message("Select a case before exporting its report.", "error");
  const button = byId("export-case-report");
  button.disabled = true;
  try {
    const report = await api(`/api/cases/${encodeURIComponent(state.currentCase.id)}/report`);
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const address = URL.createObjectURL(blob);
    const link = node("a");
    const filenameId = state.currentCase.id.replace(/[^A-Za-z0-9_-]/g, "_");
    link.href = address;
    link.download = `sentinel-case-${filenameId}.json`;
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(address), 1000);
    message(`Case report exported with SHA-256 ${report.report_integrity.digest.slice(0, 16)}…`);
  } catch (error) {
    message(error.message, "error");
  } finally {
    button.disabled = false;
  }
}

async function attachFile(event) {
  const file = event.currentTarget.files && event.currentTarget.files[0];
  if (!file || !state.currentCase) return;
  if (file.size > 262144) {
    message("Evidence files must be 256 KB or smaller.", "error");
    event.currentTarget.value = "";
    return;
  }
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    let binary = "";
    for (let offset = 0; offset < bytes.length; offset += 8192) {
      binary += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
    }
    await api(`/api/cases/${encodeURIComponent(state.currentCase.id)}/attachments`, {
      method: "POST",
      body: { filename: file.name, content_base64: btoa(binary) },
    });
    await selectCase(state.currentCase.id);
    message("Text evidence stored with secret redaction and a SHA-256 digest.");
  } catch (error) {
    message(error.message, "error");
  } finally {
    event.currentTarget.value = "";
  }
}

async function signOut() {
  try {
    await api("/api/logout", { method: "POST", body: {} });
  } catch (error) {
    message(error.message, "error");
  }
  state.currentCase = null;
  showIdentity(null);
}

async function bootstrap() {
  byId("login-form").addEventListener("submit", submitLogin);
  byId("intel-form").addEventListener("submit", submitIntel);
  byId("password-form").addEventListener("submit", changePassword);
  byId("comment-form").addEventListener("submit", submitComment);
  byId("run-demo").addEventListener("click", runDemo);
  byId("refresh-alerts").addEventListener("click", () => refresh().catch((error) => message(error.message, "error")));
  byId("assign-case").addEventListener("click", assignCase);
  byId("run-playbook").addEventListener("click", runPlaybook);
  byId("close-case").addEventListener("click", resolveCase);
  byId("export-case-report").addEventListener("click", exportCaseReport);
  byId("attachment").addEventListener("change", attachFile);
  byId("logout").addEventListener("click", signOut);
  try {
    const session = await api("/api/session");
    if (session.authenticated) {
      showIdentity(session);
      await refresh();
    } else {
      showIdentity(null);
    }
  } catch (error) {
    showIdentity(null);
    message(error.message, "error");
  }
}

document.addEventListener("DOMContentLoaded", bootstrap);
