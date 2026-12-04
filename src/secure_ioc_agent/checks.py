"""Input checks shared by the backend, the MCP servers and the CLIs.

Each caller passes the exception it raises, so error types and messages
stay those of the calling module.
"""

from datetime import UTC, datetime
from pathlib import Path

SQLITE_SUFFIXES = frozenset({".db", ".sqlite", ".sqlite3"})
MAX_RUN_ID_LENGTH = 100


def as_utc(value: datetime) -> datetime:
    """Read a stored timestamp as aware UTC (SQLite drops the zone)."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)

    return value.astimezone(UTC)


def require_text(
    raw_value: object,
    field_name: str,
    error: type[Exception],
    type_error: type[Exception] = TypeError,
) -> str:
    """Return stripped, non-blank text."""
    if not isinstance(raw_value, str):
        raise type_error(f"{field_name} must be a string")

    value = raw_value.strip()

    if not value:
        raise error(f"{field_name} cannot be blank")

    return value


def require_aware_utc(
    raw_value: object,
    field_name: str,
    error: type[Exception],
    type_error: type[Exception] = TypeError,
) -> datetime:
    """Return a timezone-aware timestamp converted to UTC."""
    if not isinstance(raw_value, datetime):
        raise type_error(f"{field_name} must be a datetime")

    if raw_value.tzinfo is None:
        raise error(f"{field_name} must include timezone information")

    return raw_value.astimezone(UTC)


def require_sha256_hex(
    raw_value: object,
    field_name: str,
    error: type[Exception],
) -> str:
    """Return a lowercase hexadecimal SHA-256 value."""
    if not isinstance(raw_value, str):
        raise TypeError(f"{field_name} must be a string")

    value = raw_value.strip()

    if len(value) != 64 or any(
        character not in "0123456789abcdef" for character in value
    ):
        raise error(f"{field_name} must be a lowercase SHA-256 value")

    return value


def validate_database_path(raw_value: str) -> Path:
    """Resolve a local SQLite file path and create its directory."""
    path = Path(raw_value).expanduser().resolve()

    if path.suffix.lower() not in SQLITE_SUFFIXES:
        raise ValueError("Database path must use .db, .sqlite or .sqlite3")

    path.parent.mkdir(parents=True, exist_ok=True)

    return path


def validate_run_id(raw_value: str) -> str:
    """Return a run ID without surrounding whitespace and of bounded length."""
    if not raw_value or raw_value != raw_value.strip():
        raise ValueError("Run ID must be non-blank without whitespace")

    if len(raw_value) > MAX_RUN_ID_LENGTH:
        raise ValueError("Run ID exceeds the maximum length")

    return raw_value
