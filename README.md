<div align="center">

**🌐 Choose Language / Selecione o Idioma / Elija el Idioma**

[![🇺🇸 English](https://img.shields.io/badge/🇺🇸%20English-Current-005CA5?style=for-the-badge)](README.md)&nbsp;&nbsp;&nbsp;[![🇧🇷 Português](https://img.shields.io/badge/🇧🇷%20Português-README__PT.md-009C3B?style=for-the-badge)](README_PT.md)&nbsp;&nbsp;&nbsp;[![🇪🇸 Español](https://img.shields.io/badge/🇪🇸%20Español-README__ES.md-C60B1E?style=for-the-badge)](README_ES.md)

</div>

---

<div align="center">

```
███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗
██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║
███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║
╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║
███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║██║     ██║
╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚═╝     ╚═╝
               SENTINEL SOC PLATFORM
       Local defensive operations and case response
```

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-3.24%2B-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![Standard Library](https://img.shields.io/badge/Runtime-Standard%20Library-444444?style=for-the-badge)
![Tests](https://img.shields.io/badge/Tests-unittest-2E7D32?style=for-the-badge)
![UI](https://img.shields.io/badge/UI-Vanilla%20JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=111111)
![Storage](https://img.shields.io/badge/Storage-SQLite-1565C0?style=for-the-badge)

<br/>

> **A local security operations workspace for synthetic defensive monitoring.**
> Ingest bounded event feeds, triage correlated alerts, and preserve case evidence.

<br/>

![Source files](https://img.shields.io/badge/First--party%20code%20and%20tests-62-005CA5?style=flat-square)
![Effective LOC](https://img.shields.io/badge/Effective%20source%20lines-verified%2010%2C567-009C3B?style=flat-square)
![Automated tests](https://img.shields.io/badge/Automated%20tests-306-2E7D32?style=flat-square)
![External runtime dependencies](https://img.shields.io/badge/External%20runtime%20dependencies-0-00897B?style=flat-square)

</div>

---

## 📑 Table of Contents

<details>
<summary>▶️ <strong>Click to expand / collapse this section</strong></summary>

<table>
<tr><th>🏗️ System</th><th>💼 Business</th></tr>
<tr><td><a href="#-overview">🌟 Overview</a></td><td><a href="#-business-rules">💼 Business Rules</a></td></tr>
<tr><td><a href="#️-system-architecture">🏗️ System Architecture</a></td><td><a href="#-functional-requirements">✅ Functional Requirements</a></td></tr>
<tr><td><a href="#️-technology-stack">🛠️ Technology Stack</a></td><td><a href="#-non-functional-requirements">⚡ Non-Functional Requirements</a></td></tr>
<tr><td><a href="#-design-patterns-applied">🎨 Design Patterns Applied</a></td><td><a href="#-data-model">🗄️ Data Model</a></td></tr>
<tr><td><a href="#-project-structure">📁 Project Structure</a></td><td><a href="#-system-flows">🔄 System Flows</a></td></tr>
<tr><td><a href="#-system-modules">📦 System Modules</a></td><td><a href="#-security">🔐 Security</a></td></tr>
<tr><th>📐 Design</th><th>🔐 Security &amp; Ops</th></tr>
<tr><td><a href="#-installation--execution">🚀 Installation &amp; Execution</a></td><td><a href="#-automated-tests">🧪 Automated Tests</a></td></tr>
<tr><td><a href="#-metrics--monitoring">📊 Metrics &amp; Monitoring</a></td><td><a href="#️-known-limitations">⚠️ Known Limitations</a></td></tr>
</table>

---

</details>

## 🌟 Overview

<details>
<summary>▶️ <strong>Click to expand / collapse this section</strong></summary>

Sentinel SOC is a local defensive monitoring and response application. Analysts can ingest synthetic or analyst-supplied events through JSON, JSON Lines, bounded RFC3164/RFC5424 syslog, CEF, LEEF, Apache, CloudTrail, Kubernetes audit, Suricata EVE, Zeek, OpenTelemetry, and Windows Event XML, GCP Audit Logs, Azure Activity Logs, and OCSF. The normalization pipeline enriches and redacts events before storing them and evaluating temporal detection rules.

Alerts can be triaged, labelled as false positives, or connected to an investigation case. Cases support assignment within an organization, analyst comments, a chronological evidence timeline, and small text attachments that are validated, redacted, hashed, and stored in the database. Defensive playbooks record simulated steps only. They never issue commands to a host or call an external response service.

The WSGI API and browser interface share the same service layer. SQLite stores tenants, identities, sessions, events, rules, alerts, cases, intelligence indicators, playbook runs, and the audit trail. The runtime uses Python's standard library; the web interface uses semantic HTML, CSS, and plain JavaScript.

### 🎯 System Objectives

| Objective | Description |
|---|---|
| 🛡️ Defensive scope | Observe security events and coordinate review without attack or exploitation features. |
| 📥 Controlled ingestion | Accept JSON, JSON Lines, syslog RFC3164/RFC5424, CEF, LEEF, Apache, CloudTrail, Kubernetes audit, Suricata EVE, Zeek, OpenTelemetry, and Windows Event XML, GCP Audit Logs, Azure Activity Logs, and OCSF records through tenant-owned connectors. |
| 🧭 Traceable detection | Keep rule versions, alert links, timestamps, and evidence event identifiers. |
| 🗂️ Case continuity | Preserve assignments, comments, attachments, playbook runs, and status changes. |
| 🧱 Tenant separation | Include the authenticated tenant in each data query and mutation. |
| 🔎 Reviewable outcomes | Show alert severity, queue age, source health, case workload, and analyst false-positive labels. |
| 🧪 Safe demonstration | Replay reserved-address synthetic events and include a known benign noise scenario. |
| 📴 Local operation | Run with an embedded SQLite database and no external runtime service. |

---

</details>

## 🏗️ System Architecture

<details>
<summary>▶️ <strong>Click to expand / collapse this section</strong></summary>

### Module Diagram

```mermaid
flowchart TB
  subgraph UI["Analyst interface"]
    Browser["Browser UI\nstatic/app.js + styles.css"]
  end
  subgraph HTTP["HTTP boundary"]
    WSGI["WSGI router\nserver.py"]
    Auth["Session, CSRF, RBAC\nidentity.py"]
  end
  subgraph Domain["Defensive services"]
    Connector["Connector registry\nconnectors.py"]
    Ingest["Normalize, deduplicate, enrich\ningestion.py + parsers.py"]
    Rule["Versioned temporal rules\nrules.py"]
    Case["Alerts, cases, evidence\ncases.py"]
    Intel["Tenant threat indicators\nintel.py"]
    Playbook["Simulated response\nplaybooks.py"]
  end
  subgraph Data["Local persistence"]
    SQLite[("SQLite\nstorage.py")]
    Audit["Action audit\naudit.py + audit_chain.py"]
  end
  Browser --> WSGI
  WSGI --> Auth
  WSGI --> Connector
  Connector --> Ingest
  Ingest --> Intel
  Ingest --> Rule
  Rule --> Case
  WSGI --> Case
  WSGI --> Playbook
  Auth --> SQLite
  Ingest --> SQLite
  Case --> SQLite
  Intel --> SQLite
  Playbook --> SQLite
  Auth --> Audit
  Case --> Audit
  style UI fill:#1e3a5f,color:#fff
  style HTTP fill:#1a3a1a,color:#fff
  style Domain fill:#3a2a1a,color:#fff
  style Data fill:#2a1a3a,color:#fff
```

### Architecture Layers

```mermaid
flowchart LR
  A["Browser and REST client"] --> B["WSGI and identity boundary"]
  B --> C["Application services"]
  C --> D["SQLite repositories and audit"]
  style A fill:#1565C0,color:#fff
  style B fill:#2E7D32,color:#fff
  style C fill:#6A1B9A,color:#fff
  style D fill:#BF360C,color:#fff
```

Each write operation opens a SQLite transaction. Event and alert writes commit together. Case status, timeline, attachment metadata, playbook result, and audit rows are tenant-scoped at their service boundary. Audit rows carry a per-tenant SHA-256 chain checked by readiness diagnostics and `GET /api/audit`; successful report exports record the report digest and collection completeness in that chain. Browser output uses DOM text nodes for event-controlled content.

---

</details>

## 🛠️ Technology Stack

<details>
<summary>▶️ <strong>Click to expand / collapse this section</strong></summary>

<table>
<tr><th>Layer</th><th>Technology</th><th>Version</th><th>Purpose</th></tr>
<tr><td rowspan="3">Runtime</td><td>Python</td><td>3.11+</td><td>Service, parsing, authentication, CLI, and WSGI API</td></tr>
<tr><td>Python standard library</td><td>Built in</td><td>HTTP, JSON, CSV, hashing, password derivation, and tests</td></tr>
<tr><td>SQLite</td><td>3.24+</td><td>Tenant-aware persistent operational state</td></tr>
<tr><td rowspan="3">Interface</td><td>HTML</td><td>HTML5</td><td>Accessible analyst workspace shell</td></tr>
<tr><td>CSS</td><td>CSS3</td><td>Responsive layout, contrast, and reduced-motion preferences</td></tr>
<tr><td>JavaScript</td><td>ES2021-compatible</td><td>Session-aware dashboard and case actions</td></tr>
<tr><td rowspan="2">Quality</td><td>unittest</td><td>Python standard library</td><td>API, security, persistence, and workflow tests</td></tr>
<tr><td>audit_scale.py</td><td>First party</td><td>Reproducible source-file and effective-line inventory</td></tr>
</table>

No external runtime package is required. The optional wheel build uses the setuptools build backend declared in `pyproject.toml`.

---

</details>

## 🎨 Design Patterns Applied

<details>
<summary>▶️ <strong>Click to expand / collapse this section</strong></summary>

| Pattern | Where | Rationale |
|---|---|---|
| Service boundary | `service.py` | Gives the API a single orchestration entry for simulation, ingestion, and overview reads. |
| Adapter registry | `connectors.py` | Registers JSON, JSONL, RFC3164/RFC5424 syslog, CEF, LEEF, Apache, CloudTrail, Kubernetes audit, Suricata EVE, Zeek, OpenTelemetry, and Windows Event XML, GCP Audit Logs, Azure Activity Logs, and OCSF connectors. |
| Normalized event value | `parsers.py` | Carries a validated canonical event and stable fingerprint through ingestion. |
| Repository boundary | `storage.py` | Centralizes schema setup, connection pragmas, transactions, and health checks. |
| Policy-based authorization | `identity.py` | Applies role levels before case, connector, playbook, and rule mutations. |
| Strategy dispatch | `rules.py` | Maps stored matcher names to supported defensive correlation strategies. |
| Chained audit events | `audit.py`, `audit_chain.py` | Records redacted actions and report exports, links each tenant's entries with SHA-256, and verifies the history. |
| Explicit state machine | `cases.py` | Restricts case transitions to the supported investigation lifecycle. |
| Simulation adapter | `playbooks.py` | Persists response plans while guaranteeing no external side effect. |
| Safe rendering | `static/app.js` | Creates text nodes rather than inserting event strings as HTML. |

---

</details>

## 📁 Project Structure

<details>
<summary>▶️ <strong>Click to expand / collapse this section</strong></summary>

```text
sentinel-soc-platform/                         # project root
├── sentinel_soc/                               # first-party application package
│   ├── audit.py, audit_chain.py                # tenant-scoped, hash-linked action history
│   ├── cases.py, reporting.py, report_verifier.py # cases, sanitized exports, and offline checksum verification
│   ├── apache.py, azure_activity.py, cef.py, cloudtrail.py, gcp_audit.py # endpoint and cloud audit parsers
│   ├── kubernetes_audit.py, leef.py, ocsf.py, opentelemetry.py, suricata_eve.py # event parsers
│   ├── rfc5424.py, stix.py, windows_event.py, zeek.py # syslog, threat intelligence, and network logs
│   ├── cli.py                                  # serve, check, demo, config, and report verification
│   ├── config.py                               # validated runtime settings
│   ├── connectors.py                           # catalog and tenant adapters
│   ├── dashboard.py                            # operational, SLA, and source metrics
│   ├── identity.py                             # passwords, sessions, roles, and tenant users
│   ├── ingestion.py                            # event admission, deduplication, detection dispatch
│   ├── intel.py                                # JSON, CSV, STIX import and event matching
│   ├── parsers.py                              # bounded format dispatch and normalization
│   ├── playbooks.py                            # defensive simulation plans
│   ├── rules.py                                # versioned temporal detection rules
│   ├── sanitize.py                             # secret redaction and safe CSV evidence
│   ├── server.py                               # WSGI API, session, CSRF, and interface shell
│   ├── service.py                              # application use cases and demo replay
│   ├── storage.py                              # SQLite schema, transaction, and health helpers
│   ├── util.py                                 # bounded shared values and timestamps
│   ├── validation.py                           # bounded, strict input validation
│   ├── static/                                 # browser assets
│   │   ├── app.js                              # analyst interactions
│   │   └── styles.css                          # responsive interface
│   └── synthetic_events.jsonl                 # 14 synthetic detection and noise records
├── tests/                                      # unittest suites
├── tools/                                      # first-party utilities
│   └── audit_scale.py                          # source inventory and threshold report
├── data/                                       # local persistent SQLite state
├── pyproject.toml                              # package metadata and entry point
├── README.md                                   # English project guide
├── README_PT.md                                # Brazilian Portuguese guide
└── README_ES.md                                # Spanish guide
```

The database is created on first startup and is excluded from source-file counts. It contains synthetic users only until an operator adds local operational data.

---

</details>

## 📦 System Modules

<details>
<summary>▶️ <strong>Click to expand / collapse this section</strong></summary>

### HTTP and analyst interface

`server.py` serves the application shell, static assets, and JSON API. It checks the host header, session, CSRF token, request body limit, and role before a mutation.

| Responsibility | Interface | Constraint |
|---|---|---|
| Session | `GET /api/session`, `POST /api/login`, `POST /api/logout` | HttpOnly, SameSite Strict cookie |
| Operations | `GET /api/dashboard`, `GET /api/metrics` | Current tenant only |
| Static UI | `/`, `/assets/app.js`, `/assets/styles.css` | Local assets, restrictive CSP |

---

### Identity and authorization

`identity.py` stores PBKDF2 password hashes, random opaque sessions, CSRF tokens, and four roles. `config.py` rejects a non-loopback bind unless remote access and secure cookies are explicitly enabled.

| Role | Read | Analyst actions | Response actions | Admin actions |
|---|---:|---:|---:|---:|
| `viewer` | ✅ | ⬜ | ⬜ | ⬜ |
| `analyst` | ✅ | ✅ | ⬜ | ⬜ |
| `responder` | ✅ | ✅ | ✅ | ⬜ |
| `tenant_admin` | ✅ | ✅ | ✅ | ✅ |

---

### Connectors and ingestion

`connectors.py` registers bounded JSON, JSONL, syslog, Apache, CEF, LEEF, CloudTrail, GCP Audit, Azure Activity, Kubernetes audit, OCSF, Suricata EVE, Windows Event XML, Zeek, and OpenTelemetry feeds. Ingestion validates tenant ownership, batch limits, and rate limits.

| Route | Input | Result |
|---|---|---|
| `POST /api/events` | Normalized event array | Tenant-checked event batch |
| `POST /api/connectors/{id}/ingest` | JSON, syslog, CEF, or LEEF records | Source-bound batch |
| `POST /api/connectors/{id}/ingest-jsonl` | JSON, syslog, CEF, or LEEF records | Parsed source-bound batch |

---

### Parsing and normalization

`parsers.py` validates event time, type, severity, actor, IP addresses, country, and bounded attributes. Raw and normalized payloads are redacted before storage. Syslog supports bounded RFC3164-like and RFC 5424 records. Apache, Azure Activity, CEF, CloudTrail, GCP Audit, Kubernetes, LEEF, OCSF, OpenTelemetry, Suricata, Windows Event XML, and Zeek parsers apply strict limits. `stix.py` converts exact STIX 2.1 indicators.

| Field | Normalization |
|---|---|
| Timestamp | Required timezone, serialized in UTC |
| IP addresses | Parsed with Python `ipaddress` |
| Event kind | Lowercase bounded event name |
| Sensitive values | Secret keys and common credentials redacted |

---

### Detection and correlation

`rules.py` stores immutable rule versions and evaluates supported matcher strategies. Correlation uses tenant, actor, event kind, event time, and configured windows. Alert deduplication groups repeated matches within a rule window.

| Rule | Match |
|---|---|
| `auth-failure-burst` | Five failed sign-ins within ten minutes |
| `success-after-failures` | A sign-in success after repeated failures |
| `privilege-change` | A recorded privileged-role grant |
| `threat-indicator-match` | An observed address, hash, or domain matches tenant intelligence |
| `rapid-country-change` | Successful sign-ins from distinct countries within one hour |

---

### Threat intelligence

`intel.py` imports validated JSON and CSV indicators for IPv4, IPv6, SHA-256, and ASCII domains. Matching and import are scoped to the authenticated organization.

| Indicator | Validation |
|---|---|
| IPv4 / IPv6 | Canonical address and declared version must agree |
| SHA-256 | Exactly 64 hexadecimal characters |
| Domain | Bounded ASCII DNS name, without URL schemes |
| Confidence | Integer from 0 through 100 |

---

### Alerts, cases, and evidence

`cases.py` implements triage, false-positive labels, case lifecycle, same-tenant assignment, redacted comments, text-only attachments, and timeline evidence. `reporting.py` exports a bounded, tenant-scoped JSON snapshot with redacted comments and evidence, attachment metadata without file bytes, collection truncation status, and a reproducible SHA-256 checksum. The checksum detects accidental content changes but is not a digital signature; `sentinel-soc verify-report` checks downloaded files offline. Attachment names are reduced to a basename; JSON and CSV contents are sanitized before a digest is stored.

| Case feature | Persisted record |
|---|---|
| Status change | Case state and timeline event |
| Assignment | Active user in the current tenant |
| Comment | Redacted comment body and author |
| Attachment | Sanitized bytes, media type, size, and SHA-256 |
| Case report export | Tenant-scoped alert events, sanitized evidence, collection status, and checksum |

---

### Defensive playbooks

`playbooks.py` offers account, endpoint, and phishing review checklists. Every step is labelled simulated, stored as a playbook run, and added to the case timeline.

| Playbook | Example review |
|---|---|
| `account-review` | Preserve identity evidence and request human-approved containment |
| `endpoint-review` | Preserve host identifiers and ask the endpoint team to review |
| `phishing-review` | Preserve the report and compare indicators without opening URLs |

---

### Persistence, audit, and operations

`storage.py` owns the SQLite schema and transaction boundary. `audit.py` records tenant, actor, object, action, request identifier, and redacted details. `audit_chain.py` seals each row to its predecessor, verifies the tenant chain, and supplies the analyst integrity panel. `dashboard.py` calculates queue, connector, SLA, workload, and false-positive metrics.

| Module | Operational data |
|---|---|
| `storage.py` | Schema integrity, foreign-key, and tenant row counts |
| `audit.py`, `audit_chain.py` | Paginated reads, JSONL export, migration, SHA-256 chaining, and integrity checks |
| `dashboard.py` | Alert age, response targets, source freshness, queue counts |
| `cli.py` | Startup, readiness check, local configuration display |

---

</details>

## 💼 Business Rules

<details>
<summary>▶️ <strong>Click to expand / collapse this section</strong></summary>

### Identity and event admission

| # | Rule | Enforcement |
|---|---|---|
| BR-01 | Every account belongs to one tenant. | Tenant foreign keys and tenant-filtered queries |
| BR-02 | A user may access only the tenant used at sign-in. | Session identity and service-level tenant argument |
| BR-03 | Analysts and above may triage and ingest events. | `require_role` before service mutation |
| BR-04 | Only tenant administrators may manage connectors, threat feeds, and rule versions. | Admin role policy |
| BR-05 | Events require an enabled source owned by the current tenant. | Connector lookup and source-bound parsing |
| BR-06 | Repeated tenant event fingerprints are accepted once. | Unique tenant/fingerprint constraint |

### Detection and response

| # | Rule | Enforcement |
|---|---|---|
| BR-07 | Rule updates create a new version. | Composite tenant/rule/version primary key |
| BR-08 | Case assignment targets an active same-tenant user. | Tenant-filtered user lookup and composite foreign key |
| BR-09 | Only responders can resolve or close cases and alerts. | State transition role check |
| BR-10 | Closed cases cannot be reopened. | Explicit case state machine |
| BR-11 | Playbooks do not execute external actions. | Simulation-only result schema |
| BR-12 | Attachments are text-only and size-bounded. | UTF-8, type, content, and byte validation |

---

</details>

## ✅ Functional Requirements

<details>
<summary>▶️ <strong>Click to expand / collapse this section</strong></summary>

| ID | Requirement | Priority | Status |
|---|---|---|---|
| RF-01 | Register tenant-owned JSON, JSONL, RFC3164/RFC5424 syslog, CEF, LEEF, Apache, CloudTrail, Kubernetes audit, Suricata EVE, Zeek, OpenTelemetry, and Windows Event XML, GCP Audit Logs, Azure Activity Logs, and OCSF connectors. | 🔴 High | ✅ Implemented |
| RF-02 | Parse and normalize bounded security events. | 🔴 High | ✅ Implemented |
| RF-03 | Deduplicate records by tenant and normalized fingerprint. | 🔴 High | ✅ Implemented |
| RF-04 | Redact common secrets and email addresses before storage. | 🔴 High | ✅ Implemented |
| RF-05 | Enrich events with imported IP, hash, and domain indicators. | 🔴 High | ✅ Implemented |
| RF-06 | Version rules and correlate events over time windows. | 🔴 High | ✅ Implemented |
| RF-07 | Assign severity to generated alerts. | 🔴 High | ✅ Implemented |
| RF-08 | Triage alerts and label false positives. | 🔴 High | ✅ Implemented |
| RF-09 | Open a case from an alert or directly. | 🔴 High | ✅ Implemented |
| RF-10 | Assign cases to active same-tenant users. | 🔴 High | ✅ Implemented |
| RF-11 | Record comments and evidence in case chronology. | 🔴 High | ✅ Implemented |
| RF-12 | Store bounded UTF-8 text attachments with SHA-256. | 🟡 Medium | ✅ Implemented |
| RF-13 | Run defensive playbooks as simulations. | 🔴 High | ✅ Implemented |
| RF-14 | Import JSON and CSV threat-intelligence feeds. | 🟡 Medium | ✅ Implemented |
| RF-15 | Display queue, workload, source health, and response targets. | 🟡 Medium | ✅ Implemented |
| RF-16 | Retain redacted action records in a tenant-scoped SHA-256 chain with request identifiers. | 🔴 High | ✅ Implemented |
| RF-17 | Authenticate with persistent, revocable sessions. | 🔴 High | ✅ Implemented |
| RF-18 | Enforce viewer, analyst, responder, and administrator roles. | 🔴 High | ✅ Implemented |
| RF-19 | Replay detections and a known benign noise alert. | 🟡 Medium | ✅ Implemented |
| RF-20 | Expose the same services through browser UI and JSON API. | 🔴 High | ✅ Implemented |

---

</details>

## ⚡ Non-Functional Requirements

<details>
<summary>▶️ <strong>Click to expand / collapse this section</strong></summary>

| ID | Category | Requirement | Target |
|---|---|---|---|
| RNF-01 | 🔐 Security | Bind to loopback by default. | `127.0.0.1` |
| RNF-02 | 🔐 Security | Require secure cookies and explicit opt-in for remote binding. | Remote mode only |
| RNF-03 | 🔐 Security | Use PBKDF2-SHA256 salted password hashes. | 260,000 iterations |
| RNF-04 | 🔐 Security | Require CSRF tokens on authenticated mutations. | Every POST mutation |
| RNF-05 | 🔐 Security | Apply organization filters to data access. | Every service query |
| RNF-06 | 🔐 Security | Bound malformed and deeply nested JSON. | 8 MiB body maximum |
| RNF-07 | 🔐 Security | Bound event batches and ingestion rates. | 250 per batch; 1,200/minute default |
| RNF-08 | 🔐 Security | Bound evidence attachment size and format. | 256 KiB default; UTF-8 text |
| RNF-09 | ♿ Accessibility | Use labels, focus styles, semantic sections, and reduced-motion support. | Core UI |
| RNF-10 | 📦 Portability | Avoid external runtime packages. | Python standard library |
| RNF-11 | 💾 Persistence | Store workflow state transactionally. | SQLite with foreign keys and WAL |
| RNF-12 | 🔎 Observability | Return request identifiers and record action audit rows. | API mutations |
| RNF-13 | 🧰 Maintainability | Keep parsing, rules, identity, and cases in separate modules. | Package boundaries |
| RNF-14 | 🧪 Verification | Exercise API, security, persistence, and workflows automatically. | `unittest` |

---

</details>

## 🗄️ Data Model

<details>
<summary>▶️ <strong>Click to expand / collapse this section</strong></summary>

### Entity-Relationship Diagram

```mermaid
erDiagram
  TENANT ||--o{ USER : owns
  TENANT ||--o{ SOURCE : configures
  TENANT ||--o{ EVENT : stores
  TENANT ||--o{ RULE : versions
  TENANT ||--o{ ALERT : receives
  RULE ||--o{ ALERT : detects
  ALERT ||--o{ ALERT_EVENT : links
  EVENT ||--o{ ALERT_EVENT : supports
  ALERT ||--o| CASE : opens
  USER ||--o{ CASE : assigned
  CASE ||--o{ CASE_COMMENT : documents
  CASE ||--o{ ATTACHMENT : preserves
  CASE ||--o{ TIMELINE : records
  CASE ||--o{ PLAYBOOK_RUN : simulates
  TENANT ||--o{ THREAT_INDICATOR : imports
  TENANT ||--o{ AUDIT_LOG : audits
  USER ||--o{ SESSION : authenticates
  TENANT {
    text id PK "tenant key"
    text name "display name"
  }
  USER {
    text id PK "user key"
    text tenant_id FK "organization boundary"
    text username "tenant-unique login"
    text role "viewer, analyst, responder, tenant_admin"
    text password_hash "PBKDF2 digest"
  }
  SOURCE {
    text id PK "connector key"
    text tenant_id FK "organization boundary"
    text kind "json, jsonl, syslog, cef, leef, leef"
    integer enabled "admission switch"
  }
  EVENT {
    text id PK "event key"
    text tenant_id FK "organization boundary"
    text fingerprint "tenant-unique digest"
    text occurred_at "UTC observation time"
    text event_type "normalized kind"
  }
  RULE {
    text id PK "logical rule id"
    integer version PK "immutable version number"
    text matcher "supported strategy name"
    text severity "alert severity"
  }
  ALERT {
    text id PK "alert key"
    text rule_id FK "rule version reference"
    text status "new, triaged, closed, false_positive"
    text dedup_key "correlation window key"
  }
  CASE {
    text id PK "case key"
    text alert_id FK "optional source alert"
    text status "investigation state"
    text assignee_id FK "same-tenant user"
  }
  TIMELINE {
    text id PK "evidence entry"
    text case_id FK "parent case"
    text kind "case, evidence, or playbook action"
    text evidence_json "redacted detail"
  }
```

| Store | Important fields | Boundary |
|---|---|---|
| `events` | Source, fingerprint, timestamp, normalized fields, redacted raw JSON | Unique `(tenant_id, fingerprint)` |
| `rules` | Logical ID, version, matcher, severity, window, enabled | Unique `(tenant_id, id, version)` |
| `alerts` | Rule version, status, severity, dedup key, summary | Unique tenant/dedup key |
| `cases` | Alert, status, priority, assignee, summary | Tenant-filtered reads and transitions |
| `attachments` | Sanitized content, UTF-8 media type, size, SHA-256 | Tenant and case checks |
| `audit_log` | Actor, action, target, request ID, redacted JSON, previous and entry hashes | Read-only API with chain status |

---

</details>

## 🔄 System Flows

<details>
<summary>▶️ <strong>Click to expand / collapse this section</strong></summary>

### Event ingestion and detection

```mermaid
sequenceDiagram
  autonumber
  actor Analyst as 👤 Analyst
  participant API as 🌐 WSGI API
  participant Parser as 🧹 Normalizer
  participant Intel as 🧭 Threat Intel
  participant Rule as 🚨 Rule Engine
  participant DB as 🗄️ SQLite
  Analyst->>API: Submit bounded event batch
  API->>API: Check session, CSRF, role, tenant, and rate
  API->>Parser: Parse connector record
  Parser->>Parser: Validate fields and redact secrets
  Parser->>DB: Insert event if fingerprint is new
  Parser->>Intel: Match tenant indicators
  Intel-->>Rule: Enrichment matches
  Rule->>DB: Correlate time window and save alert
  DB-->>Analyst: Accepted, duplicate, rejected, alert IDs
```

### Alert to investigation

```mermaid
flowchart TD
  A["New alert"] --> B{"Analyst review"}
  B -->|Benign| C["Label false positive"]
  B -->|Needs work| D["Triage alert"]
  D --> E["Open linked case"]
  E --> F["Assign same-tenant owner"]
  F --> G["Add comment and evidence"]
  G --> H["Run simulated playbook"]
  H --> I["Resolve case and close alert"]
```

### Case lifecycle

```mermaid
stateDiagram-v2
  [*] --> open
  open --> investigating
  open --> contained
  open --> resolved
  investigating --> contained
  investigating --> resolved
  contained --> investigating
  contained --> resolved
  resolved --> closed
  resolved --> investigating
  closed --> [*]
```

### Playbook simulation

```mermaid
sequenceDiagram
  autonumber
  actor Responder as 👤 Responder
  participant Case as 🗂️ Case Service
  participant Book as 📋 Playbook
  participant Audit as 🧾 Audit Trail
  Responder->>Case: Select open investigation
  Case->>Book: Validate playbook and role
  Book->>Book: Create simulated checklist
  Book->>Case: Store run and timeline evidence
  Case->>Audit: Record action and request identifier
  Book-->>Responder: Completed simulation, no external action
```

---

</details>

## 🔐 Security

<details>
<summary>▶️ <strong>Click to expand / collapse this section</strong></summary>

### Implemented Controls

| Control | Implementation | Effect |
|---|---|---|
| Authentication | PBKDF2 hashes and opaque stored sessions | No plaintext password in SQLite |
| Session cookie | HttpOnly, SameSite Strict, optional Secure flag | Reduces browser script and cross-site exposure |
| CSRF | Per-session random token checked on each mutation | Rejects unapproved browser writes |
| Authorization | Explicit role level before every sensitive mutation | Separates viewer, analyst, responder, and admin work |
| Tenant isolation | Tenant ID in each service query and mutation | Prevents cross-organization record access |
| Host validation | Host allowlist and guarded non-loopback binding | Reduces host-header and accidental remote exposure |
| Input bounds | Body, batch, JSON depth, field, and attachment limits | Contains malformed or oversized records |
| Audit integrity | Per-tenant SHA-256 links verified on readiness and audit reads | Detects edits, missing rows, and broken links |
| Data redaction | Secret keys, bearer/basic tokens, and email addresses | Reduces sensitive data stored in event and evidence text |
| Attachment safety | UTF-8 text only, basename filenames, JSON/CSV sanitization | Prevents path writes and rejects binary payloads |
| Browser output | `textContent`, CSP, `nosniff`, no-store responses | Prevents event text from becoming active markup |

### Known Security Limitations

> [!WARNING]
> The included users and passphrases are synthetic demo credentials. Rotate them before sharing any running instance. The built-in WSGI server is intended for local demonstration, not production service.

| Limitation | Risk | Mitigation path |
|---|---|---|
| No SSO or MFA integration | Local password is the only authentication factor | Connect an approved identity provider before production use |
| SQLite file protection follows OS permissions | Local administrators can read or alter the database | Place data on a restricted encrypted volume and back it up securely |
| No external signed audit anchor | A local database owner could recompute the unkeyed chain | Export signed batches to a separate protected store |
| No external malware scan | Text attachments are validated but not scanned by an AV engine | Keep the allowlist and scan through an approved evidence gateway |
| Limited syslog grammar | Non-matching vendor messages are rejected | Add explicit tested parsers for each deployed format |
| In-process login throttling | Limits reset when the process restarts | Put a shared rate limiter in front of multi-process deployments |

---

</details>

## 🚀 Installation & Execution

<details>
<summary>▶️ <strong>Click to expand / collapse this section</strong></summary>

### Prerequisites

- Python 3.11 or newer.
- SQLite 3.24 or newer, available through Python's `sqlite3` module.
- A writable project `data/` directory, or a configured `SENTINEL_DATA_DIR`.
- No network service or external runtime dependency is required.

### Build

```powershell
# Run from the project root.
python -m pip wheel --no-deps --no-build-isolation . -w .\dist

# Verify package metadata and imports.
python -m compileall -q sentinel_soc tests tools
```

### Execution

```powershell
# Initialize SQLite and print readiness checks.
python -m sentinel_soc.cli check

# Start the local browser interface and REST API.
python -m sentinel_soc.cli serve

# Open http://127.0.0.1:8080, then sign in as responder.
# Demo password: ChangeMe-Responder-8421
```

Available CLI commands are `serve`, `check`, `demo`, `config`, and `verify-report`. Set `SENTINEL_DATA_DIR` to change the database directory. Set `SENTINEL_MAX_EVENTS`, `SENTINEL_INGEST_PER_MINUTE`, `SENTINEL_MAX_BODY_BYTES`, or `SENTINEL_MAX_ATTACHMENT_BYTES` to adjust bounded defaults. A non-loopback bind requires `SENTINEL_ALLOW_REMOTE=1`, `SENTINEL_COOKIE_SECURE=1`, a TLS reverse proxy, and an explicit `SENTINEL_TRUSTED_HOSTS` allowlist.

| Command | Purpose |
|---|---|
| `python -m sentinel_soc.cli serve` | Start WSGI interface and API |
| `python -m sentinel_soc.cli check` | Check database integrity and schema readiness |
| `python -m sentinel_soc.cli demo` | Print synthetic-user sign-in guidance |
| `python -m sentinel_soc.cli config` | Display non-secret runtime limits |
| `python tools/audit_scale.py` | List source files and line thresholds |
| `python -m sentinel_soc.cli verify-report .\data\case-report.json` | Verify a bounded local report checksum and structure |

---

</details>

## 🧪 Automated Tests

<details>
<summary>▶️ <strong>Click to expand / collapse this section</strong></summary>

### Test Architecture

```mermaid
flowchart LR
  A["unittest"] --> B["WSGI API contract"]
  A --> C["Connector and parser behavior"]
  A --> D["Tenant, auth, and redaction"]
  A --> E["Rule, dashboard, and feed behavior"]
  A --> F["SQLite and audit behavior"]
  A --> G["Alert-to-case response workflow"]
```

| Test file | Coverage |
|---|---|
| `tests/test_api.py` | Login, CSRF, host checks, user roles, connector API, audit integrity, and password rotation |
| `tests/test_ingestion.py` | JSON/syslog parsing, source ownership, redaction, deduplication, and limits |
| `tests/test_cef_parser.py`, `test_rfc5424_parser.py`, `test_leef_parser.py`, `test_apache_parser.py`, `test_cloudtrail_parser.py`, `test_kubernetes_audit_parser.py`, `test_suricata_eve_parser.py`, `test_windows_event_parser.py`, `test_zeek_parser.py`, `test_opentelemetry_parser.py`, `test_stix_import.py`, `test_extended_connector_ingestion.py`, `test_gcp_audit_parser.py`, `test_azure_activity_parser.py`, `test_ocsf_parser.py` | CEF, RFC 5424, LEEF, Apache, CloudTrail, GCP, Azure, Kubernetes, OCSF, Suricata, Windows XML, Zeek, OpenTelemetry, STIX, limits, redaction, and registered connector ingestion |
| `tests/test_rules_and_metrics.py` | Rule versions, indicator import, false-positive metrics, and SLA inputs |
| `tests/test_security_and_tenants.py` | Password hashing, tenant boundaries, JSON limits, and redaction |
| `tests/test_storage_and_audit.py`, `tests/test_audit_chain.py` | Schema health, audit export, legacy migration, chain links, tamper detection, CSV safety, and utilities |
| `tests/test_workflow.py`, `tests/test_reporting.py`, `tests/test_report_verifier.py` | Synthetic response workflow, bounded report exports, checksum verification, strict JSON import, and tamper handling |

### Running the Tests

```powershell
# Run all standard-library tests.
python -m unittest discover -s tests -v

# Run a single end-to-end response test.
python -m unittest tests.test_workflow.DefensiveWorkflowTests.test_case_can_be_triaged_assigned_documented_and_closed -v

# Reproduce the file-count and effective-line report.
python tools/audit_scale.py
```

### Manual Acceptance Checklist

| Check | Expected result |
|---|---|
| Sign in as `responder` | Dashboard appears with the current organization |
| Run synthetic simulation | Events are normalized and detection alerts appear |
| Open a high-severity alert | A linked case and evidence entries appear |
| Assign, comment, and attach text | Case metadata and timeline update |
| Run account or endpoint playbook | A simulation is saved without external changes |
| Resolve the case | Case and linked alert closure are recorded |
| Verify a downloaded case report | The offline verifier confirms structure and checksum without claiming source authenticity |
| Mark the lab-noise alert | False-positive count changes in quality metrics |
| Sign in to the other demo tenant | Its events, indicators, and cases remain separate |

---

</details>

## 📊 Metrics & Monitoring

<details>
<summary>▶️ <strong>Click to expand / collapse this section</strong></summary>

### Codebase Metrics

| Metric | Verified value |
|---|---:|
| First-party `.py`, `.js`, and `.css` files inventoried | 62 |
| Files with at least 101 effective lines | 62 |
| Effective lines across counted files | 10,567 |
| Files below 101 effective lines | 0 |
| Required 1,001 files reached | No, 62 counted files |
| Automated test methods | 306 |
| Runtime third-party dependencies | 0 |

The reproducible auditor excludes blank and comment-only lines for Python, JavaScript, and CSS. It lists each file and any per-file shortfall. It does not classify documentation, configuration, data, SQLite files, caches, or generated output as code.

### Runtime Signals

| Signal | Source |
|---|---|
| Events accepted, duplicated, and rejected | Ingestion response and event counts |
| Open alerts by severity and age | `GET /api/dashboard` |
| Response-target breaches | Dashboard `response_sla` section |
| Connector freshness | Dashboard `ingestion_health` section |
| Case assignment and workload | Dashboard workload list |
| False-positive labels | Dashboard detection-quality summary |
| Recent administrative actions and audit-chain status | `GET /api/audit` |
| SQLite, foreign-key, and audit-chain health | `python -m sentinel_soc.cli check` |

```powershell
# Check persistent state and schema health.
python -m sentinel_soc.cli check

# Review configured limits without displaying secrets.
python -m sentinel_soc.cli config

# Inspect the API readiness endpoint.
Invoke-RestMethod http://127.0.0.1:8080/api/health

# Review source inventory and threshold status.
python tools/audit_scale.py --json
```

| Status | Meaning |
|---|---|
| HTTP 200 | Read or requested mutation completed |
| HTTP 201 | A case, connector, playbook run, or import was created |
| HTTP 202 | An ingestion batch was accepted for processing |
| HTTP 400 | Request body or validation failed |
| HTTP 401 | Sign-in is missing or invalid |
| HTTP 403 | Role or CSRF policy denied the action |
| HTTP 404 | Tenant-scoped resource does not exist |
| HTTP 409 | Unique or relational constraint conflict |
| HTTP 429 | Tenant ingestion limit was reached |
| HTTP 500 | Unexpected server error; use returned request ID for local logs |

---

</details>

## ⚠️ Known Limitations

<details>
<summary>▶️ <strong>Click to expand / collapse this section</strong></summary>

> [!IMPORTANT]
> The demo feed uses documentation-range IP addresses and reserved `.invalid` names. It is training data, not live threat intelligence or a production connector.

| Category | Issue | Status |
|---|---|---|
| Scale request | The requested 1,001 substantive code and test files are not present. | ⚠️ Open: audit verifies 62 qualifying files; 939 remain. |
| Web server | `wsgiref` is a local demonstration server without production concurrency controls. | ⚠️ Open |
| Identity | Demo accounts are seeded with example passphrases; no SSO or MFA is connected. | ⚠️ Open |
| Connectors | Connectors are pull-free local API adapters; no scheduled polling or message broker is included. | ➕ Intentional |
| Detection | Rule matchers are a fixed safe set rather than a user-authored expression language. | ➕ Intentional |
| Syslog | Supports bounded RFC3164-like and RFC 5424 structured messages; vendor-specific extensions are not covered. | ?? Open |
| Audit | The chain detects row edits and gaps; a privileged local owner can recompute it without an external signed anchor. | ⚠️ Open |
| Attachments | Text files are validated and sanitized; there is no antivirus scanning service. | ⚠️ Open |
| Enrichment | Country values are supplied by synthetic events; no external geolocation or ASN lookup exists. | ➕ Intentional |
| Backup | WAL databases require SQLite-aware backup and restore procedures. | ⚠️ Open |

> [!TIP]
> The highest-value next step is a production identity and deployment adapter with externally protected audit export.

---

</details>

---

<div align="center">

---

### 🛡️ Sentinel SOC Platform

*Observe carefully. Preserve evidence. Respond with approval.*

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square)
![SQLite](https://img.shields.io/badge/SQLite-transactional-003B57?style=flat-square)
![Tests](https://img.shields.io/badge/unittest-306%20passing-2E7D32?style=flat-square)
![Network](https://img.shields.io/badge/Runtime-local-00897B?style=flat-square)

<br/>

```
"A clear timeline turns signals into evidence.
 A careful response turns evidence into learning."
```

</div>
