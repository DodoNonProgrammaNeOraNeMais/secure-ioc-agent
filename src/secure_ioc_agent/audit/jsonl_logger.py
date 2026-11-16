"""Append-only JSON Lines audit logging with secret redaction."""

import json
import os
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

from secure_ioc_agent.audit.models import (
    AuditEvent,
    JsonValue,
)

MAX_AUDIT_EVENT_BYTES = 65_536
REDACTED_VALUE = "[REDACTED]"

SENSITIVE_KEY_PARTS = (
    "api_key",
    "apikey",
    "authorization",
    "bearer",
    "client_secret",
    "credential",
    "password",
    "secret",
    "token",
)


class AuditLoggingError(RuntimeError):
    """Raised when an audit event cannot be safely recorded."""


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
        encoded_event = (
            json.dumps(
                payload,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")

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