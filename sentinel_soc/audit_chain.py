"""Tamper-evident, tenant-scoped SHA-256 chaining for action audit rows."""

from __future__ import annotations

import hashlib
import hmac
import sqlite3
from collections.abc import Mapping
from typing import Any

from .util import canonical_json


AUDIT_GENESIS = "0" * 64
_HASHED_FIELDS = (
    "id", "tenant_id", "actor_id", "action", "object_type", "object_id",
    "request_id", "details_json", "created_at", "previous_hash",
)
_CHAIN_COLUMNS = {"previous_hash", "entry_hash"}


def audit_hash_material(entry: Mapping[str, Any]) -> dict[str, Any]:
    """Select and type-check values that are bound into one row digest."""
    missing = [field for field in _HASHED_FIELDS if field not in entry]
    if missing:
        raise ValueError("audit row is missing fields required by its hash")
    row_id = entry["id"]
    if isinstance(row_id, bool) or not isinstance(row_id, int) or row_id < 1:
        raise ValueError("audit row id must be a positive integer")
    for field in ("tenant_id", "action", "object_type", "object_id", "request_id",
                  "details_json", "created_at", "previous_hash"):
        if not isinstance(entry[field], str):
            raise ValueError(f"audit row {field} must be text")
    actor = entry["actor_id"]
    if actor is not None and not isinstance(actor, str):
        raise ValueError("audit row actor id must be text or null")
    return {field: entry[field] for field in _HASHED_FIELDS}


def audit_entry_hash(entry: Mapping[str, Any]) -> str:
    """Hash a canonical representation of all audit data and its predecessor."""
    material = audit_hash_material(entry)
    return hashlib.sha256(canonical_json(material).encode("utf-8", errors="strict")).hexdigest()


def is_digest(value: Any) -> bool:
    """Return whether a value is a lowercase SHA-256 hexadecimal digest."""
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(character in "0123456789abcdef" for character in value)


def verify_audit_entry(entry: Mapping[str, Any], expected_previous: str | None = None) -> dict[str, Any]:
    """Verify one stored row and optionally require a specific chain predecessor."""
    previous = entry.get("previous_hash")
    digest = entry.get("entry_hash")
    if not is_digest(previous):
        return {"valid": False, "reason": "invalid_previous_hash"}
    if expected_previous is not None and not hmac.compare_digest(previous, expected_previous):
        return {"valid": False, "reason": "chain_link_mismatch"}
    if not is_digest(digest):
        return {"valid": False, "reason": "invalid_entry_hash"}
    try:
        expected = audit_entry_hash(entry)
    except (TypeError, ValueError, UnicodeError):
        return {"valid": False, "reason": "invalid_row_shape"}
    if not hmac.compare_digest(digest, expected):
        return {"valid": False, "reason": "entry_hash_mismatch"}
    return {"valid": True, "reason": None}


def verify_audit_chain(connection: sqlite3.Connection, tenant_id: str) -> dict[str, Any]:
    """Stream and verify every row in one tenant chain using constant memory."""
    if not isinstance(tenant_id, str) or not tenant_id or len(tenant_id) > 160:
        raise ValueError("tenant id must be bounded non-empty text")
    cursor = connection.execute(
        "SELECT * FROM audit_log WHERE tenant_id=? ORDER BY id ASC", (tenant_id,),
    )
    expected_previous = AUDIT_GENESIS
    inspected = 0
    for row in cursor:
        entry = dict(row)
        inspected += 1
        check = verify_audit_entry(entry, expected_previous)
        if not check["valid"]:
            return {"tenant_id": tenant_id, "valid": False, "inspected": inspected,
                    "invalid_id": entry.get("id"), "reason": check["reason"]}
        expected_previous = entry["entry_hash"]
    return {"tenant_id": tenant_id, "valid": True, "inspected": inspected,
            "invalid_id": None, "reason": None}


def verify_audit_tip(connection: sqlite3.Connection, tenant_id: str) -> dict[str, Any]:
    """Check the last row and its immediate predecessor before appending."""
    rows = connection.execute(
        "SELECT * FROM audit_log WHERE tenant_id=? ORDER BY id DESC LIMIT 2", (tenant_id,),
    ).fetchall()
    if not rows:
        return {"valid": True, "tip_hash": AUDIT_GENESIS, "invalid_id": None, "reason": None}
    newest = dict(rows[0])
    expected_previous = dict(rows[1])["entry_hash"] if len(rows) == 2 else AUDIT_GENESIS
    check = verify_audit_entry(newest, expected_previous)
    if not check["valid"]:
        return {"valid": False, "tip_hash": None, "invalid_id": newest.get("id"),
                "reason": check["reason"]}
    return {"valid": True, "tip_hash": newest["entry_hash"],
            "invalid_id": None, "reason": None}


def verify_all_audit_chains(connection: sqlite3.Connection) -> dict[str, Any]:
    """Verify each known tenant without exposing audit details or identities."""
    tenant_ids = [row[0] for row in connection.execute("SELECT id FROM tenants ORDER BY id")]
    results = [verify_audit_chain(connection, tenant_id) for tenant_id in tenant_ids]
    return {
        "valid": all(result["valid"] for result in results),
        "tenants_checked": len(results),
        "entries_checked": sum(result["inspected"] for result in results),
        "invalid_tenants": [result["tenant_id"] for result in results if not result["valid"]],
        "results": results,
    }


def migrate_audit_chain(connection: sqlite3.Connection) -> int:
    """Add hash columns and backfill only a legacy schema with no prior hashes."""
    owns_transaction = not connection.in_transaction
    if owns_transaction:
        connection.execute("BEGIN IMMEDIATE")
    try:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(audit_log)")}
        if not columns:
            raise RuntimeError("audit_log table is required before hash-chain migration")
        missing = _CHAIN_COLUMNS - columns
        if not missing:
            if owns_transaction:
                connection.execute("COMMIT")
            return 0
        present_chain_columns = _CHAIN_COLUMNS & columns
        if present_chain_columns:
            names = sorted(present_chain_columns)
            where = " OR ".join(f"{name}<>''" for name in names)
            existing = connection.execute(
                f"SELECT 1 FROM audit_log WHERE {where} LIMIT 1"
            ).fetchone()
            if existing:
                raise RuntimeError("partial audit hash-chain state requires operator review")
        if "previous_hash" in missing:
            connection.execute(
                "ALTER TABLE audit_log ADD COLUMN previous_hash TEXT NOT NULL DEFAULT ''"
            )
        if "entry_hash" in missing:
            connection.execute(
                "ALTER TABLE audit_log ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''"
            )
        previous_by_tenant: dict[str, str] = {}
        migrated = 0
        rows = connection.execute("SELECT * FROM audit_log ORDER BY tenant_id,id").fetchall()
        for row in rows:
            entry = dict(row)
            tenant_id = entry["tenant_id"]
            previous = previous_by_tenant.get(tenant_id, AUDIT_GENESIS)
            entry["previous_hash"] = previous
            digest = audit_entry_hash(entry)
            connection.execute(
                "UPDATE audit_log SET previous_hash=?,entry_hash=? WHERE id=?",
                (previous, digest, entry["id"]),
            )
            previous_by_tenant[tenant_id] = digest
            migrated += 1
        if owns_transaction:
            connection.execute("COMMIT")
        return migrated
    except BaseException:
        if owns_transaction and connection.in_transaction:
            connection.execute("ROLLBACK")
        raise
