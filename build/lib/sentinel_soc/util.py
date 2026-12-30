"""Small deterministic helpers shared across service boundaries."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Iterator, Sequence, TypeVar


T = TypeVar("T")
UTC = timezone.utc


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(12)}"


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def json_value(row: Any) -> dict[str, Any]:
    return dict(row) if row is not None else {}


def parse_utc(value: str) -> datetime:
    """Parse an ISO timestamp and return an aware UTC datetime."""
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("timestamp must be ISO-8601 text")
    candidate = value.strip().replace("Z", "+00:00")
    parsed = datetime.fromisoformat(candidate)
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include a timezone")
    return parsed.astimezone(UTC)


def iso_utc(value: datetime, timespec: str = "seconds") -> str:
    """Serialize an aware timestamp with a normalized UTC offset."""
    if value.tzinfo is None:
        raise ValueError("datetime must include a timezone")
    if timespec not in {"seconds", "milliseconds", "microseconds", "minutes", "hours"}:
        raise ValueError("timespec is not supported")
    return value.astimezone(UTC).isoformat(timespec=timespec)


def utc_window(seconds: int, end: datetime | None = None) -> tuple[str, str]:
    """Return a bounded UTC interval for event-store searches."""
    if isinstance(seconds, bool) or not isinstance(seconds, int) or not 1 <= seconds <= 31_536_000:
        raise ValueError("window must be from one second to one year")
    upper = end or datetime.now(UTC)
    if upper.tzinfo is None:
        raise ValueError("window end must include a timezone")
    upper = upper.astimezone(UTC)
    return iso_utc(upper - timedelta(seconds=seconds)), iso_utc(upper)


def bounded_integer(value: Any, label: str, minimum: int, maximum: int) -> int:
    """Validate numeric limits without accepting booleans as integers."""
    if isinstance(value, bool):
        raise ValueError(f"{label} must be an integer")
    if isinstance(value, str):
        if not re.fullmatch(r"-?\d{1,12}", value.strip()):
            raise ValueError(f"{label} must be an integer")
        value = int(value)
    if not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"{label} must be between {minimum} and {maximum}")
    return value


def bounded_limit(value: Any, default: int, minimum: int, maximum: int) -> int:
    """Choose a safe query limit while allowing an omitted caller value."""
    if value is None:
        return default
    return bounded_integer(value, "limit", minimum, maximum)


def page_window(page: Any, page_size: Any, maximum_size: int = 500) -> tuple[int, int]:
    """Translate one-based page controls to bounded SQL limit and offset values."""
    safe_page = bounded_integer(page, "page", 1, 10_000_000)
    safe_size = bounded_integer(page_size, "page_size", 1, maximum_size)
    return safe_size, (safe_page - 1) * safe_size


def chunks(values: Sequence[T], size: int) -> Iterator[Sequence[T]]:
    """Yield slices no larger than size, retaining caller order."""
    if isinstance(size, bool) or not isinstance(size, int) or not 1 <= size <= 10_000:
        raise ValueError("chunk size must be between 1 and 10000")
    for start in range(0, len(values), size):
        yield values[start:start + size]


def unique_ordered(values: Iterable[T]) -> list[T]:
    """Remove repeated hashable values without changing first-seen order."""
    seen: set[T] = set()
    result: list[T] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def constant_time_equal(first: str, second: str) -> bool:
    """Compare opaque string credentials without a data-dependent early exit."""
    if not isinstance(first, str) or not isinstance(second, str):
        return False
    return hmac.compare_digest(first.encode("utf-8"), second.encode("utf-8"))


def sha256_bytes(value: bytes) -> str:
    """Hash bounded evidence bytes without converting them through text."""
    if not isinstance(value, bytes):
        raise TypeError("digest input must be bytes")
    return hashlib.sha256(value).hexdigest()


def finite_number(value: Any, label: str) -> float:
    """Return a finite numeric measurement or reject non-finite values."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be numeric")
    converted = float(value)
    if not math.isfinite(converted):
        raise ValueError(f"{label} must be finite")
    return converted


def dotted_value(mapping: Any, path: str, default: Any = None) -> Any:
    """Read a nested mapping path without raising for absent intermediate keys."""
    if not isinstance(mapping, dict) or not isinstance(path, str) or not path:
        return default
    current: Any = mapping
    for segment in path.split("."):
        if not isinstance(current, dict) or segment not in current:
            return default
        current = current[segment]
    return current


def merge_counts(target: dict[str, int], incoming: dict[str, int]) -> dict[str, int]:
    """Add validated non-negative counts to a new summary mapping."""
    merged = dict(target)
    for key, count in incoming.items():
        if not isinstance(key, str) or not key or isinstance(count, bool):
            raise ValueError("count summaries require named non-negative integer values")
        if not isinstance(count, int) or count < 0:
            raise ValueError("count summaries require integer values")
        merged[key] = merged.get(key, 0) + count
    return merged


def clipped_text(value: Any, maximum: int, fallback: str = "") -> str:
    """Bound log and status text while replacing control characters."""
    if not isinstance(value, str):
        value = fallback
    if maximum < 1:
        raise ValueError("maximum text length must be positive")
    return "".join(character for character in value[:maximum]
                   if character in "\t\n\r" or ord(character) >= 32)


def validate_identifier_prefix(value: str, prefix: str) -> bool:
    """Check identifiers minted by new_id without accepting a foreign type."""
    if not isinstance(value, str) or not isinstance(prefix, str):
        return False
    return value.startswith(prefix + "_") and re.fullmatch(
        re.escape(prefix) + r"_[a-f0-9]{24}", value
    ) is not None


def minute_bucket(value: str) -> str:
    """Normalize an aware timestamp to its UTC minute for rate counters."""
    moment = parse_utc(value)
    return moment.strftime("%Y-%m-%dT%H:%M")
