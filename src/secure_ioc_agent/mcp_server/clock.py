"""Server-side clock used by MCP tools for every business timestamp."""

from collections.abc import Callable
from datetime import UTC, datetime

Clock = Callable[[], datetime]


def system_clock() -> datetime:
    """Return the current server time as an aware UTC datetime."""
    return datetime.now(UTC)


def read_clock(clock: Clock) -> datetime:
    """Read one timestamp and reject naive values from injected clocks."""
    value = clock()

    if value.tzinfo is None:
        raise ValueError("Server clock must return timezone-aware datetimes")

    return value.astimezone(UTC)
