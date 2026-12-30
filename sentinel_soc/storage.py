"""SQLite persistence, tenant-aware transaction boundaries, and schema setup."""

from __future__ import annotations

import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Iterator

from .config import Settings
from .identity import hash_password
from .util import now_utc


SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    username TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('viewer','analyst','responder','tenant_admin')),
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    UNIQUE(tenant_id, username),
    UNIQUE(id, tenant_id)
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sources (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    UNIQUE(id, tenant_id)
);
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    source_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    actor TEXT,
    source_ip TEXT,
    destination_ip TEXT,
    outcome TEXT,
    country TEXT,
    raw_json TEXT NOT NULL,
    normalized_json TEXT NOT NULL,
    inserted_at TEXT NOT NULL,
    UNIQUE(tenant_id, fingerprint),
    FOREIGN KEY(source_id, tenant_id) REFERENCES sources(id, tenant_id)
);
CREATE INDEX IF NOT EXISTS ix_events_tenant_time ON events(tenant_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS ix_events_actor_time ON events(tenant_id, actor, occurred_at DESC);
CREATE TABLE IF NOT EXISTS rules (
    id TEXT NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    version INTEGER NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    matcher TEXT NOT NULL,
    severity TEXT NOT NULL,
    window_seconds INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_by TEXT REFERENCES users(id),
    created_at TEXT NOT NULL,
    PRIMARY KEY(tenant_id, id, version)
);
CREATE INDEX IF NOT EXISTS ix_rules_active ON rules(tenant_id, enabled, id, version);
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    rule_id TEXT NOT NULL,
    rule_version INTEGER NOT NULL,
    dedup_key TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('new','triaged','closed','false_positive')),
    summary TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(tenant_id, dedup_key),
    FOREIGN KEY(tenant_id, rule_id, rule_version)
      REFERENCES rules(tenant_id, id, version)
);
CREATE INDEX IF NOT EXISTS ix_alerts_queue ON alerts(tenant_id, status, severity, updated_at DESC);
CREATE TABLE IF NOT EXISTS alert_events (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    alert_id TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    event_id TEXT NOT NULL REFERENCES events(id),
    linked_at TEXT NOT NULL,
    PRIMARY KEY(alert_id, event_id)
);
CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    alert_id TEXT,
    title TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('open','investigating','contained','resolved','closed')),
    priority TEXT NOT NULL CHECK(priority IN ('low','medium','high','critical')),
    assignee_id TEXT,
    summary TEXT NOT NULL,
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(alert_id) REFERENCES alerts(id),
    FOREIGN KEY(assignee_id, tenant_id) REFERENCES users(id, tenant_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS ix_case_alert ON cases(tenant_id, alert_id) WHERE alert_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_cases_queue ON cases(tenant_id, status, priority, updated_at DESC);
CREATE TABLE IF NOT EXISTS case_comments (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    author_id TEXT NOT NULL REFERENCES users(id),
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS attachments (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    uploader_id TEXT NOT NULL REFERENCES users(id),
    filename TEXT NOT NULL,
    media_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    content BLOB NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS timeline (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    actor_id TEXT REFERENCES users(id),
    kind TEXT NOT NULL,
    summary TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_timeline_case ON timeline(tenant_id, case_id, created_at);
CREATE TABLE IF NOT EXISTS threat_indicators (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    indicator_type TEXT NOT NULL CHECK(indicator_type IN ('ipv4','ipv6','sha256','domain')),
    value TEXT NOT NULL,
    confidence INTEGER NOT NULL CHECK(confidence BETWEEN 0 AND 100),
    source TEXT NOT NULL,
    description TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(tenant_id, indicator_type, value)
);
CREATE TABLE IF NOT EXISTS playbook_runs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    playbook_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('completed','failed')),
    result_json TEXT NOT NULL,
    actor_id TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    actor_id TEXT REFERENCES users(id),
    action TEXT NOT NULL,
    object_type TEXT NOT NULL,
    object_id TEXT NOT NULL,
    request_id TEXT NOT NULL,
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    previous_hash TEXT NOT NULL DEFAULT '',
    entry_hash TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_audit_tenant_time ON audit_log(tenant_id, created_at DESC);
CREATE TABLE IF NOT EXISTS ingestion_buckets (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    minute TEXT NOT NULL,
    event_count INTEGER NOT NULL,
    PRIMARY KEY(tenant_id, minute)
);
"""


def connect(path: Path) -> sqlite3.Connection:
    """Open an isolated SQLite connection with foreign keys and bounded waits."""
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=5.0, isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 5000")
    connection.execute("PRAGMA journal_mode = WAL")
    connection.execute("PRAGMA secure_delete = ON")
    return connection


@contextmanager
def database(path: Path) -> Iterator[sqlite3.Connection]:
    """Open a connection for one operation and always close its file descriptor."""
    connection = connect(path)
    try:
        yield connection
    finally:
        connection.close()


@contextmanager
def transaction(connection: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Provide an atomic write boundary and roll back every exceptional exit."""
    connection.execute("BEGIN IMMEDIATE")
    try:
        yield connection
        connection.execute("COMMIT")
    except BaseException:
        connection.execute("ROLLBACK")
        raise


def initialize(settings: Settings) -> None:
    """Create schema and a demo organization without overwriting user state."""
    settings.ensure_directories()
    with database(settings.database) as db:
        db.executescript(SCHEMA)
        from .audit_chain import migrate_audit_chain
        migrate_audit_chain(db)
        _seed_demo(db)


def _seed_demo(db: sqlite3.Connection) -> None:
    from .util import new_id, now_utc

    now = now_utc()
    with transaction(db):
        db.execute(
            "INSERT OR IGNORE INTO tenants(id,name,created_at) VALUES(?,?,?)",
            ("tenant-demo", "Northstar Demo SOC", now),
        )
        tenant_id = "tenant-demo"
        demo_users = (
            ("user-admin", "admin", "tenant_admin", "ChangeMe-Admin-8421"),
            ("user-analyst", "analyst", "analyst", "ChangeMe-Analyst-8421"),
            ("user-responder", "responder", "responder", "ChangeMe-Responder-8421"),
            ("user-viewer", "viewer", "viewer", "ChangeMe-Viewer-8421"),
        )
        for user_id, name, role, password in demo_users:
            existing = db.execute(
                "SELECT id FROM users WHERE tenant_id=? AND username=?", (tenant_id, name)
            ).fetchone()
            if existing is None:
                db.execute(
                    "INSERT INTO users(id,tenant_id,username,password_hash,role,created_at) "
                    "VALUES(?,?,?,?,?,?)",
                    (user_id, tenant_id, name, hash_password(password), role, now),
                )
        db.execute(
            "INSERT OR IGNORE INTO sources(id,tenant_id,name,kind,created_at) VALUES(?,?,?,?,?)",
            ("source-synthetic", tenant_id, "Synthetic identity and endpoint feed", "jsonl", now),
        )
        db.execute(
            "INSERT OR IGNORE INTO tenants(id,name,created_at) VALUES(?,?,?)",
            ("tenant-blue", "Blue Team Lab", now),
        )
        if db.execute("SELECT 1 FROM users WHERE tenant_id='tenant-blue'").fetchone() is None:
            db.execute(
                "INSERT INTO users(id,tenant_id,username,password_hash,role,created_at) "
                "VALUES(?,?,?,?,?,?)",
                (
                    new_id("usr"), "tenant-blue", "blue-analyst",
                    hash_password("ChangeMe-Blue-8421"), "analyst", now,
                ),
            )
            db.execute(
                "INSERT INTO sources(id,tenant_id,name,kind,created_at) VALUES(?,?,?,?,?)",
                ("source-blue", "tenant-blue", "Blue synthetic feed", "jsonl", now),
            )


def schema_health(connection: sqlite3.Connection) -> dict[str, object]:
    """Check SQLite integrity, foreign keys, and required logical tables."""
    required = {"tenants", "users", "sessions", "sources", "events", "rules", "alerts",
                "cases", "case_comments", "attachments", "timeline", "threat_indicators",
                "playbook_runs", "audit_log", "ingestion_buckets"}
    found = {row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
    )}
    integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
    foreign_keys = connection.execute("PRAGMA foreign_key_check").fetchmany(100)
    missing = sorted(required - found)
    audit_columns = {row[1] for row in connection.execute("PRAGMA table_info(audit_log)")}
    missing_audit_hashes = sorted({"previous_hash", "entry_hash"} - audit_columns)
    return {"integrity": integrity, "foreign_key_violations": len(foreign_keys),
            "tables_found": len(found), "missing_tables": missing,
            "missing_audit_hash_columns": missing_audit_hashes,
            "healthy": integrity == "ok" and not foreign_keys and not missing
            and not missing_audit_hashes}


def prune_expired_sessions(connection: sqlite3.Connection, maximum: int = 10000) -> int:
    """Remove a bounded batch of expired session rows while retaining audit evidence."""
    if isinstance(maximum, bool) or not 1 <= maximum <= 100_000:
        raise ValueError("maximum session cleanup batch must be from 1 to 100000")
    expired = connection.execute(
        "SELECT token_hash FROM sessions WHERE expires_at<? ORDER BY expires_at LIMIT ?",
        (now_utc(), maximum),
    ).fetchall()
    if not expired:
        return 0
    connection.executemany("DELETE FROM sessions WHERE token_hash=?",
                           [(row["token_hash"],) for row in expired])
    return len(expired)


def tenant_storage_stats(connection: sqlite3.Connection, tenant_id: str) -> dict[str, int]:
    """Report tenant-scoped event, case, evidence, and audit row counts."""
    counts = connection.execute(
        "SELECT (SELECT COUNT(*) FROM sources WHERE tenant_id=?) sources," 
        "(SELECT COUNT(*) FROM events WHERE tenant_id=?) events," 
        "(SELECT COUNT(*) FROM alerts WHERE tenant_id=?) alerts," 
        "(SELECT COUNT(*) FROM cases WHERE tenant_id=?) cases," 
        "(SELECT COUNT(*) FROM attachments WHERE tenant_id=?) attachments," 
        "(SELECT COALESCE(SUM(size),0) FROM attachments WHERE tenant_id=?) attachment_bytes," 
        "(SELECT COUNT(*) FROM audit_log WHERE tenant_id=?) audit_entries",
        (tenant_id,) * 7,
    ).fetchone()
    return dict(counts)
