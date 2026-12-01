"""UTC time helpers with a single ISO-8601 representation."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

ISO_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def to_iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime(ISO_FORMAT)


def now_iso() -> str:
    return to_iso(utcnow())


def parse_iso(value: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError("timestamp must be a string")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def iso_after(*, minutes: float = 0, seconds: float = 0) -> str:
    return to_iso(utcnow() + timedelta(minutes=minutes, seconds=seconds))


def is_expired(timestamp: str, *, now: datetime | None = None) -> bool:
    current = now or utcnow()
    return parse_iso(timestamp) <= current


def age_seconds(timestamp: str, *, now: datetime | None = None) -> float:
    current = now or utcnow()
    return max(0.0, (current - parse_iso(timestamp)).total_seconds())


def human_duration(seconds: float) -> str:
    seconds = max(0.0, float(seconds))
    if seconds < 60:
        return f"{seconds:.0f}s"
    minutes, sec = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes}m{sec:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h{minutes:02d}m"


def format_timestamp(timestamp: str) -> str:
    try:
        return parse_iso(timestamp).strftime("%Y-%m-%d %H:%M:%SZ")
    except (ValueError, TypeError):
        return str(timestamp)
