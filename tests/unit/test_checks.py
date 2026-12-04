"""Shared input checks: each error branch raises the exception of the caller."""

from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from secure_ioc_agent.checks import (
    as_utc,
    require_aware_utc,
    require_sha256_hex,
    require_text,
    validate_database_path,
    validate_run_id,
)


class CallerError(ValueError):
    """Exception of a calling module."""


def test_as_utc_reads_naive_values_as_utc_and_converts_aware_ones() -> None:
    naive = datetime(2026, 11, 23, 15, 0)
    aware = datetime(2026, 11, 23, 16, 0, tzinfo=timezone(timedelta(hours=1)))

    assert as_utc(naive) == datetime(2026, 11, 23, 15, 0, tzinfo=UTC)
    assert as_utc(aware) == datetime(2026, 11, 23, 15, 0, tzinfo=UTC)


def test_require_text_strips_and_raises_the_caller_errors() -> None:
    assert require_text("  PLAN-0001 ", "Plan ID", CallerError) == "PLAN-0001"

    with pytest.raises(CallerError, match="Plan ID cannot be blank"):
        require_text("   ", "Plan ID", CallerError)

    with pytest.raises(TypeError, match="Plan ID must be a string"):
        require_text(7, "Plan ID", CallerError)

    with pytest.raises(CallerError, match="Plan ID must be a string"):
        require_text(7, "Plan ID", CallerError, type_error=CallerError)


def test_require_aware_utc_rejects_other_types_and_naive_values() -> None:
    aware = datetime(2026, 11, 23, 16, 0, tzinfo=timezone(timedelta(hours=1)))

    assert require_aware_utc(aware, "Timestamp", CallerError).tzinfo is UTC

    with pytest.raises(TypeError, match="Timestamp must be a datetime"):
        require_aware_utc("2026-11-23", "Timestamp", CallerError)

    with pytest.raises(CallerError, match="Timestamp must be a datetime"):
        require_aware_utc("2026-11-23", "Timestamp", CallerError, CallerError)

    with pytest.raises(CallerError, match="must include timezone information"):
        require_aware_utc(datetime(2026, 11, 23), "Timestamp", CallerError)


@pytest.mark.parametrize(
    "value",
    ["A" * 64, "a" * 63, "a" * 65, "g" * 64],
)
def test_require_sha256_hex_accepts_only_lowercase_hex(value: str) -> None:
    with pytest.raises(CallerError, match="Hash must be a lowercase SHA-256"):
        require_sha256_hex(value, "Hash", CallerError)


def test_require_sha256_hex_strips_and_rejects_non_strings() -> None:
    assert require_sha256_hex(f" {'a' * 64} ", "Hash", CallerError) == "a" * 64

    with pytest.raises(TypeError, match="Hash must be a string"):
        require_sha256_hex(None, "Hash", CallerError)


def test_validate_database_path_accepts_sqlite_suffixes(tmp_path: Path) -> None:
    path = validate_database_path(str(tmp_path / "new" / "demo.sqlite3"))

    assert path.parent.is_dir()

    with pytest.raises(ValueError, match="must use .db, .sqlite or .sqlite3"):
        validate_database_path(str(tmp_path / "demo.txt"))


@pytest.mark.parametrize("value", ["", " RUN-1", "RUN-1 ", "R" * 101])
def test_validate_run_id_rejects_blank_padded_or_long_values(value: str) -> None:
    with pytest.raises(ValueError, match="Run ID"):
        validate_run_id(value)


def test_validate_run_id_accepts_a_canonical_value() -> None:
    assert validate_run_id("AGENT-VIDEO-05") == "AGENT-VIDEO-05"
