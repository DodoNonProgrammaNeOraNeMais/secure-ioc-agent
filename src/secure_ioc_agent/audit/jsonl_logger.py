"""Append-only JSON Lines audit logging with secret redaction."""

import hashlib
import json
import os
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

from secure_ioc_agent.audit.models import (
    AuditEvent,
    JsonValue,
)

MAX_AUDIT_EVENT_BYTES = 65_536
# Largest single detail value (tool arguments or result) kept verbatim;
# the remaining 16 KiB cover identifiers and the other event fields.
MAX_AUDITED_VALUE_BYTES = 49_152
REDACTED_VALUE = "[REDACTED]"

SENSITIVE_KEY_PARTS = (
    "api_key",
    "apikey",
    "authorization",
    "bearer",
    "client_secret",
    "cookie",
    "credential",
    "password",
    "secret",
    "token",
)

# Token counts and token limits of the model: numbers, not secrets. The
# names are listed in full, so that "token" keeps redacting every other
# field (access_token, session_token, csrf_token, tokens, ...).
_TOKEN_COUNT_KEY_PATTERN = re.compile(
    r"^(?:max_)?(?:input|output|total|prompt|completion)_tokens$"
)


class AuditLoggingError(RuntimeError):
    """Raised when an audit event cannot be safely recorded."""


def audit_value(
    value: JsonValue,
) -> JsonValue:
    """Return a value for audit details, summarized when too large.

    Values whose canonical ASCII JSON exceeds MAX_AUDITED_VALUE_BYTES
    are replaced by their length and SHA-256, so that one event always
    fits MAX_AUDIT_EVENT_BYTES. Content is never silently truncated.
    """
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=True,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")
    except (TypeError, ValueError) as exc:
        raise AuditLoggingError(
            "Audit value is not standard JSON"
        ) from exc

    if len(encoded) <= MAX_AUDITED_VALUE_BYTES:
        return value

    return {
        "omitted": True,
        "length": len(encoded),
        "sha256": hashlib.sha256(encoded).hexdigest(),
    }


class JsonlAuditLogger:
    """Append immutable structured events to one local JSONL file."""

    def __init__(
        self,
        log_path: str | Path,
    ) -> None:
        self._log_path = _validate_log_path(log_path)

    @property
    def log_path(self) -> Path:
        """Return the validated audit-log path."""
        return self._log_path

    def write(
        self,
        event: AuditEvent,
    ) -> None:
        """Validate, redact and append one audit event."""
        payload = _event_to_payload(event)

        # ASCII-only output keeps one event per line even for readers
        # that split on U+2028, U+2029 or U+0085; allow_nan=False keeps
        # the file standard JSON.
        try:
            encoded_event = (
                json.dumps(
                    payload,
                    ensure_ascii=True,
                    allow_nan=False,
                    sort_keys=True,
                    separators=(",", ":"),
                )
                + "\n"
            ).encode("ascii")
        except ValueError as exc:
            raise AuditLoggingError(
                "Audit event contains a non-standard JSON value"
            ) from exc

        if len(encoded_event) > MAX_AUDIT_EVENT_BYTES:
            raise AuditLoggingError(
                "Audit event exceeds the maximum allowed size"
            )

        try:
            self._log_path.parent.mkdir(
                parents=True,
                exist_ok=True,
            )

            with self._log_path.open(
                mode="ab",
            ) as log_file:
                log_file.write(encoded_event)
                log_file.flush()
                os.fsync(log_file.fileno())
        except OSError as exc:
            raise AuditLoggingError(
                "Audit event could not be written"
            ) from exc


def _validate_log_path(
    raw_path: str | Path,
) -> Path:
    """Validate a local JSON Lines destination."""
    path = Path(raw_path).expanduser()

    if path.suffix.lower() not in {
        ".jsonl",
        ".ndjson",
    }:
        raise ValueError(
            "Audit log must use .jsonl or .ndjson"
        )

    return path.resolve()


def _event_to_payload(
    event: AuditEvent,
) -> dict[str, JsonValue]:
    """Convert and validate one audit event."""
    run_id = _require_non_blank_text(
        event.run_id,
        field_name="run_id",
    )

    if event.step < 0:
        raise AuditLoggingError(
            "Audit event step cannot be negative"
        )

    timestamp = _as_utc(event.timestamp)

    _validate_optional_non_negative_integer(
        event.duration_ms,
        field_name="duration_ms",
    )
    _validate_optional_non_negative_integer(
        event.input_tokens,
        field_name="input_tokens",
    )
    _validate_optional_non_negative_integer(
        event.output_tokens,
        field_name="output_tokens",
    )
    _validate_optional_non_negative_integer(
        event.total_tokens,
        field_name="total_tokens",
    )

    if (
        event.total_tokens is not None
        and event.input_tokens is not None
        and event.output_tokens is not None
        and event.total_tokens
        != event.input_tokens + event.output_tokens
    ):
        raise AuditLoggingError(
            "Audit token totals are inconsistent"
        )

    redacted_details = _redact_value(
        event.details,
    )

    if not isinstance(redacted_details, dict):
        raise AuditLoggingError(
            "Audit event details must be an object"
        )

    return {
        "run_id": run_id,
        "step": event.step,
        "event": event.event_type.value,
        "timestamp": timestamp.isoformat(),
        "success": event.success,
        "duration_ms": event.duration_ms,
        "provider": event.provider,
        "model": event.model,
        "tool_name": event.tool_name,
        "input_tokens": event.input_tokens,
        "output_tokens": event.output_tokens,
        "total_tokens": event.total_tokens,
        "error_type": event.error_type,
        "details": redacted_details,
    }


def _redact_value(
    value: object,
    key_name: str | None = None,
) -> JsonValue:
    """Recursively redact secret-bearing fields."""
    if (
        key_name is not None
        and _is_sensitive_key(key_name)
        and not _is_token_count(key_name, value)
    ):
        return REDACTED_VALUE

    if value is None:
        return None

    if isinstance(value, bool | int | float | str):
        return value

    if isinstance(value, Mapping):
        redacted_mapping: dict[str, JsonValue] = {}

        for raw_key, nested_value in value.items():
            key = str(raw_key)
            redacted_mapping[key] = _redact_value(
                nested_value,
                key_name=key,
            )

        return redacted_mapping

    if (
        isinstance(value, Sequence)
        and not isinstance(
            value,
            str | bytes | bytearray,
        )
    ):
        return [
            _redact_value(item)
            for item in value
        ]

    raise AuditLoggingError(
        "Audit event details contain an unsupported value"
    )


def _is_token_count(
    key_name: str,
    value: object,
) -> bool:
    """Return whether one field is a token count or a token limit.

    Both the name and the value must match: an integer (never a bool)
    under one of the listed names. Text under the same name, which could
    hold anything, stays redacted.
    """
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and _TOKEN_COUNT_KEY_PATTERN.fullmatch(key_name) is not None
    )


def _is_sensitive_key(
    key_name: str,
) -> bool:
    """Return whether one field name may contain a secret."""
    normalized_key = key_name.casefold().replace(
        "-",
        "_",
    )

    return any(
        sensitive_part in normalized_key
        for sensitive_part in SENSITIVE_KEY_PARTS
    )


def _require_non_blank_text(
    raw_value: object,
    field_name: str,
) -> str:
    """Return non-blank canonical text."""
    if not isinstance(raw_value, str):
        raise AuditLoggingError(
            f"{field_name} must be a string"
        )

    if not raw_value or raw_value != raw_value.strip():
        raise AuditLoggingError(
            f"{field_name} must be non-blank "
            "without surrounding whitespace"
        )

    return raw_value


def _validate_optional_non_negative_integer(
    raw_value: int | None,
    field_name: str,
) -> None:
    """Validate one optional counter or duration."""
    if raw_value is None:
        return

    if (
        not isinstance(raw_value, int)
        or isinstance(raw_value, bool)
        or raw_value < 0
    ):
        raise AuditLoggingError(
            f"{field_name} must be a non-negative integer"
        )


def _as_utc(
    raw_value: datetime,
) -> datetime:
    """Normalize one aware timestamp to UTC."""
    if not isinstance(raw_value, datetime):
        raise AuditLoggingError(
            "Audit event timestamp must be a datetime"
        )

    if raw_value.tzinfo is None:
        raise AuditLoggingError(
            "Audit event timestamp must include timezone information"
        )

    return raw_value.astimezone(UTC)