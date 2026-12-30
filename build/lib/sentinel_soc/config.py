"""Validated configuration for the self-contained Sentinel deployment."""

from __future__ import annotations

import os
import ipaddress
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class Settings:
    """Runtime paths and limits, with safe local defaults."""

    root: Path
    database: Path
    demo_feed: Path
    host: str
    port: int
    max_body_bytes: int
    max_events_per_batch: int
    max_attachment_bytes: int
    ingest_events_per_minute: int
    session_hours: int
    cookie_secure: bool
    allow_remote: bool
    trusted_hosts: tuple[str, ...]
    allow_demo_reset: bool

    @classmethod
    def from_environment(cls, root: Path | None = None) -> "Settings":
        """Load bounded settings; invalid environment values fail closed."""
        project_root = (root or Path(__file__).resolve().parent.parent).resolve()
        default_data = project_root / "data"
        if root is None and not (project_root / "pyproject.toml").is_file():
            default_data = _installed_data_dir()
        data_dir = Path(os.environ.get("SENTINEL_DATA_DIR", default_data))
        data_dir = data_dir.expanduser().resolve()
        port = _bounded_int("SENTINEL_PORT", 8080, 1, 65535)
        max_body = _bounded_int("SENTINEL_MAX_BODY_BYTES", 1_048_576, 4096, 8_388_608)
        max_batch = _bounded_int("SENTINEL_MAX_EVENTS", 250, 1, 1000)
        max_attachment = _bounded_int("SENTINEL_MAX_ATTACHMENT_BYTES", 262_144, 1024, 1_048_576)
        ingest_limit = _bounded_int("SENTINEL_INGEST_PER_MINUTE", 1200, 10, 100_000)
        session_hours = _bounded_int("SENTINEL_SESSION_HOURS", 8, 1, 72)
        host = os.environ.get("SENTINEL_HOST", "127.0.0.1").strip()
        if not host or len(host) > 255 or any(ch.isspace() for ch in host):
            raise ValueError("SENTINEL_HOST must be a non-empty host name or IP address")
        secure_cookie = _truthy(os.environ.get("SENTINEL_COOKIE_SECURE", "0"))
        allow_remote = _truthy(os.environ.get("SENTINEL_ALLOW_REMOTE", "0"))
        if not _loopback_host(host) and not (allow_remote and secure_cookie):
            raise ValueError(
                "non-loopback binding requires SENTINEL_ALLOW_REMOTE=1 and "
                "SENTINEL_COOKIE_SECURE=1 behind a TLS reverse proxy"
            )
        default_hosts = (host, "localhost", "127.0.0.1", "::1")
        configured_hosts = os.environ.get("SENTINEL_TRUSTED_HOSTS")
        trusted_hosts = tuple(dict.fromkeys(
            _validated_host(item) for item in configured_hosts.split(",")
        )) if configured_hosts else default_hosts
        return cls(
            root=project_root,
            database=data_dir / "sentinel.sqlite3",
            demo_feed=Path(__file__).resolve().parent / "synthetic_events.jsonl",
            host=host,
            port=port,
            max_body_bytes=max_body,
            max_events_per_batch=max_batch,
            max_attachment_bytes=max_attachment,
            ingest_events_per_minute=ingest_limit,
            session_hours=session_hours,
            cookie_secure=secure_cookie,
            allow_remote=allow_remote,
            trusted_hosts=trusted_hosts,
            allow_demo_reset=_truthy(os.environ.get("SENTINEL_ALLOW_DEMO_RESET", "1")),
        )

    def ensure_directories(self) -> None:
        """Create only the configured data directory, never arbitrary paths."""
        self.database.parent.mkdir(parents=True, exist_ok=True)

    def runtime_limits(self) -> dict[str, int]:
        """Expose effective ingestion and body limits without exposing secrets."""
        return {
            "request_body_bytes": self.max_body_bytes,
            "events_per_batch": self.max_events_per_batch,
            "attachment_bytes": self.max_attachment_bytes,
            "events_per_tenant_minute": self.ingest_events_per_minute,
            "session_hours": self.session_hours,
        }


def _truthy(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _bounded_int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError as error:
        raise ValueError(f"{name} must be an integer") from error
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def _loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _validated_host(raw_host: str) -> str:
    value = raw_host.strip().lower().strip("[]")
    if not value or len(value) > 255 or any(
        character.isspace() or character in "/\\?#@" for character in value
    ):
        raise ValueError("SENTINEL_TRUSTED_HOSTS contains an invalid host name")
    return value


def _installed_data_dir() -> Path:
    """Choose a per-user writable location when running from an installed wheel."""
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "SentinelSOC" / "data"
    return Path.home() / ".local" / "share" / "sentinel-soc-platform"
