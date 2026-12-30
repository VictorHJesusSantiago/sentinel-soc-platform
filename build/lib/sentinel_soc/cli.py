"""Command-line entry points for local service startup and synthetic demonstrations."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .config import Settings
from .identity import Principal
from .service import SentinelService
from .storage import database, schema_health
from .util import now_utc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel-soc",
        description="Run a local defensive security operations platform.",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    serve = subcommands.add_parser("serve", help="start the analyst interface and API")
    serve.add_argument("--host", help="bind address, defaults to SENTINEL_HOST or loopback")
    serve.add_argument("--port", type=int, help="listen port, defaults to SENTINEL_PORT or 8080")
    demo = subcommands.add_parser("demo", help="initialize the database and print synthetic user access")
    demo.add_argument("--json", action="store_true", help="print machine-readable status")
    check = subcommands.add_parser("check", help="initialize schema and show local readiness")
    check.add_argument("--root", type=Path, help=argparse.SUPPRESS)
    subcommands.add_parser("config", help="show effective non-secret runtime limits")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        settings = Settings.from_environment(getattr(args, "root", None))
        service = SentinelService(settings)
        if args.command == "serve":
            from wsgiref.simple_server import make_server
            from .server import create_application

            host = args.host or settings.host
            port = args.port or settings.port
            if not 1 <= port <= 65535:
                parser.error("port must be between 1 and 65535")
            print(f"Sentinel SOC listening on http://{host}:{port}")
            print("Synthetic demo users: admin, analyst, responder, viewer")
            with make_server(host, port, create_application(service)) as server:
                server.serve_forever()
            return 0
        if args.command == "check":
            report = readiness_report(service)
            print(json.dumps(report, indent=2))
            return 0 if report["ready"] else 2
        if args.command == "config":
            print(print_runtime_help(settings))
            return 0
        if args.command == "demo":
            status = {"ready": True, "database": str(settings.database),
                      "interface": f"http://{settings.host}:{settings.port}",
                      "demo_users": ["admin", "analyst", "responder", "viewer"],
                      "demo_password": "ChangeMe-<Role>-8421",
                      "next": "start the service, sign in, then select Run synthetic simulation"}
            print(json.dumps(status, indent=2) if args.json else _format_demo(status))
            return 0
    except (OSError, ValueError, RuntimeError) as error:
        print(f"sentinel-soc: {error}", file=sys.stderr)
        return 2
    parser.error("unsupported command")
    return 2


def _format_demo(status: dict[str, object]) -> str:
    return "\n".join([
        "Sentinel SOC Platform is ready.",
        f"Database: {status['database']}",
        f"Analyst interface: {status['interface']}",
        "Demo accounts: admin / analyst / responder / viewer",
        "Demo password pattern: ChangeMe-<Role>-8421, for example ChangeMe-Responder-8421",
        f"Next: {status['next']}",
        "Change demo passwords before sharing a deployment.",
    ])


def readiness_report(service: SentinelService) -> dict[str, object]:
    """Check schema readability, foreign keys, synthetic sources, and storage health."""
    settings = service.settings
    with database(settings.database) as connection:
        integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
        schema = schema_health(connection)
        foreign_violations = connection.execute("PRAGMA foreign_key_check").fetchmany(20)
        tenants = connection.execute("SELECT COUNT(*) FROM tenants").fetchone()[0]
        users = connection.execute("SELECT COUNT(*) FROM users WHERE active=1").fetchone()[0]
        sources = connection.execute("SELECT COUNT(*) FROM sources WHERE enabled=1").fetchone()[0]
        events = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        alerts = connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        pending_sessions = connection.execute(
            "SELECT COUNT(*) FROM sessions WHERE expires_at < ?", (now_utc(),)
        ).fetchone()[0]
        tables = connection.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchone()[0]
    database_bytes = settings.database.stat().st_size if settings.database.exists() else 0
    report: dict[str, object] = {
        "ready": schema["healthy"] and integrity == "ok" and not foreign_violations and tenants >= 1 and sources >= 1,
        "database_integrity": integrity,
        "schema_health": schema,
        "foreign_key_violations": len(foreign_violations),
        "schema_tables": tables,
        "tenants": tenants,
        "active_users": users,
        "enabled_connectors": sources,
        "events": events,
        "alerts": alerts,
        "expired_sessions_to_prune": pending_sessions,
        "database_bytes": database_bytes,
        "database": str(settings.database),
        "bind_host": settings.host,
        "remote_access_enabled": settings.allow_remote,
        "cookie_secure": settings.cookie_secure,
    }
    return report


def print_runtime_help(settings: Settings) -> str:
    """Return concise diagnostics without exposing database records or secrets."""
    return "\n".join([
        f"Host: {settings.host}",
        f"Port: {settings.port}",
        f"Database: {settings.database}",
        f"Maximum request body: {settings.max_body_bytes} bytes",
        f"Maximum ingestion batch: {settings.max_events_per_batch} events",
        f"Per-tenant rate: {settings.ingest_events_per_minute} events/minute",
        f"Maximum attachment: {settings.max_attachment_bytes} bytes",
        f"Secure cookie: {settings.cookie_secure}",
        f"Trusted hosts: {', '.join(settings.trusted_hosts)}",
    ])


if __name__ == "__main__":
    raise SystemExit(main())
