from __future__ import annotations

from datetime import UTC, datetime


def utcnow() -> datetime:
    return datetime.now(UTC)


def utcnow_iso() -> str:
    return utcnow().isoformat(timespec="seconds").replace("+00:00", "Z")


def format_local_time(dt: datetime | None = None) -> str:
    value = dt or utcnow()
    return value.astimezone().strftime("%H:%M:%S")
