import json
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

import pytest

from secure_ioc_agent.audit.jsonl_logger import (
    MAX_AUDIT_EVENT_BYTES,
    REDACTED_VALUE,
    AuditLoggingError,
    JsonlAuditLogger,
)
from secure_ioc_agent.audit.models import (
    AuditEvent,
    AuditEventType,
    JsonValue,
)


def test_writes_one_structured_json_line(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "agent-audit.jsonl"
    logger = JsonlAuditLogger(log_path)

    logger.write(
        AuditEvent(
            run_id="RUN-0001",
            step=1,
            event_type=AuditEventType.MODEL_RESPONSE,
            timestamp=datetime(
                2026,
                11,
                8,
                17,
                30,
                tzinfo=UTC,
            ),
            success=True,
            duration_ms=250,
            provider="openai-compatible-local",
            model="synthetic-qwen-model",
            input_tokens=20,
            output_tokens=10,
            total_tokens=30,
            details={
                "finish_reason": "stop",
            },
        )
    )

    lines = log_path.read_text(
        encoding="utf-8"
    ).splitlines()

    assert len(lines) == 1

    payload = json.loads(lines[0])

    assert payload == {
        "run_id": "RUN-0001",
        "step": 1,
        "event": "MODEL_RESPONSE",
        "timestamp": "2026-11-08T17:30:00+00:00",
        "success": True,
        "duration_ms": 250,
        "provider": "openai-compatible-local",
        "model": "synthetic-qwen-model",
        "tool_name": None,
        "input_tokens": 20,
        "output_tokens": 10,
        "total_tokens": 30,
        "error_type": None,
        "details": {
            "finish_reason": "stop",
        },
    }


def test_appends_events_without_overwriting(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "agent-audit.jsonl"
    logger = JsonlAuditLogger(log_path)

    logger.write(
        AuditEvent(
            run_id="RUN-0001",
            step=0,
            event_type=AuditEventType.RUN_STARTED,
        )
    )
    logger.write(
        AuditEvent(
            run_id="RUN-0001",
            step=1,
            event_type=AuditEventType.RUN_COMPLETED,
            success=True,
        )
    )

    lines = log_path.read_text(
        encoding="utf-8"
    ).splitlines()

    assert len(lines) == 2
    assert json.loads(lines[0])["event"] == "RUN_STARTED"
    assert json.loads(lines[1])["event"] == "RUN_COMPLETED"


def test_redacts_nested_secret_fields(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "agent-audit.jsonl"
    logger = JsonlAuditLogger(log_path)

    logger.write(
        AuditEvent(
            run_id="RUN-0001",
            step=1,
            event_type=AuditEventType.MODEL_REQUEST,
            details={
                "api_key": "synthetic-secret",
                "headers": {
                    "Authorization": (
                        "Bearer synthetic-secret"
                    ),
                    "content_type": "application/json",
                },
                "nested": [
                    {
                        "client-secret": "secret-value",
                        "request_id": "REQ-0001",
                    }
                ],
            },
        )
    )

    payload = json.loads(
        log_path.read_text(encoding="utf-8")
    )

    assert payload["details"]["api_key"] == REDACTED_VALUE
    assert (
        payload["details"]["headers"]["Authorization"]
        == REDACTED_VALUE
    )
    assert (
        payload["details"]["headers"]["content_type"]
        == "application/json"
    )
    assert (
        payload["details"]["nested"][0]["client-secret"]
        == REDACTED_VALUE
    )
    assert (
        payload["details"]["nested"][0]["request_id"]
        == "REQ-0001"
    )


@pytest.mark.parametrize(
    "log_name",
    [
        "audit.txt",
        "audit.log",
        "audit.json",
        "audit",
    ],
)
def test_rejects_unsupported_log_extension(
    tmp_path: Path,
    log_name: str,
) -> None:
    with pytest.raises(ValueError):
        JsonlAuditLogger(
            tmp_path / log_name
        )


@pytest.mark.parametrize(
    "event",
    [
        AuditEvent(
            run_id="",
            step=0,
            event_type=AuditEventType.RUN_STARTED,
        ),
        AuditEvent(
            run_id=" RUN-0001",
            step=0,
            event_type=AuditEventType.RUN_STARTED,
        ),
        AuditEvent(
            run_id="RUN-0001",
            step=-1,
            event_type=AuditEventType.RUN_STARTED,
        ),
        AuditEvent(
            run_id="RUN-0001",
            step=0,
            event_type=AuditEventType.MODEL_RESPONSE,
            input_tokens=10,
            output_tokens=5,
            total_tokens=99,
        ),
    ],
)
def test_rejects_invalid_event(
    tmp_path: Path,
    event: AuditEvent,
) -> None:
    logger = JsonlAuditLogger(
        tmp_path / "audit.jsonl"
    )

    with pytest.raises(AuditLoggingError):
        logger.write(event)

    assert not logger.log_path.exists()


def test_rejects_naive_timestamp(
    tmp_path: Path,
) -> None:
    logger = JsonlAuditLogger(
        tmp_path / "audit.jsonl"
    )

    with pytest.raises(
        AuditLoggingError,
        match="timezone",
    ):
        logger.write(
            AuditEvent(
                run_id="RUN-0001",
                step=0,
                event_type=AuditEventType.RUN_STARTED,
                timestamp=datetime(
                    2026,
                    11,
                    8,
                    17,
                    30,
                ),
            )
        )


def test_rejects_unsupported_detail_value(
    tmp_path: Path,
) -> None:
    logger = JsonlAuditLogger(
        tmp_path / "audit.jsonl"
    )

    with pytest.raises(
        AuditLoggingError,
        match="unsupported value",
    ):
        logger.write(
            AuditEvent(
                run_id="RUN-0001",
                step=0,
                event_type=AuditEventType.RUN_STARTED,
                details={
                    "invalid": cast(
                        JsonValue,
                        object(),
                    ),
                },
            )
        )


def test_rejects_oversized_event(
    tmp_path: Path,
) -> None:
    logger = JsonlAuditLogger(
        tmp_path / "audit.jsonl"
    )

    with pytest.raises(
        AuditLoggingError,
        match="maximum allowed size",
    ):
        logger.write(
            AuditEvent(
                run_id="RUN-0001",
                step=0,
                event_type=AuditEventType.RUN_STARTED,
                details={
                    "content": "x"
                    * MAX_AUDIT_EVENT_BYTES,
                },
            )
        )


def test_wraps_directory_creation_failure(
    tmp_path: Path,
) -> None:
    blocking_file = tmp_path / "not-a-directory"
    blocking_file.write_text("x", encoding="utf-8")
    logger = JsonlAuditLogger(
        blocking_file / "audit.jsonl"
    )

    with pytest.raises(
        AuditLoggingError,
        match="could not be written",
    ):
        logger.write(
            AuditEvent(
                run_id="RUN-0001",
                step=0,
                event_type=AuditEventType.RUN_STARTED,
            )
        )

    assert blocking_file.read_text(
        encoding="utf-8"
    ) == "x"

def test_token_counts_and_limits_are_not_redacted(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "agent-audit.jsonl"
    JsonlAuditLogger(log_path).write(
        AuditEvent(
            run_id="RUN-0001",
            step=0,
            event_type=AuditEventType.RUN_STARTED,
            details={
                "max_iterations": 8,
                "max_total_tokens": 32768,
                "max_output_tokens": 1024,
                "usage": {
                    "input_tokens": 120,
                    "output_tokens": 30,
                    "total_tokens": 150,
                    "prompt_tokens": 120,
                    "completion_tokens": 30,
                },
            },
        )
    )

    details = json.loads(log_path.read_text(encoding="utf-8"))["details"]

    assert details["max_total_tokens"] == 32768
    assert details["max_output_tokens"] == 1024
    assert details["usage"] == {
        "input_tokens": 120,
        "output_tokens": 30,
        "total_tokens": 150,
        "prompt_tokens": 120,
        "completion_tokens": 30,
    }


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("token", "synthetic-secret"),
        ("tokens", 3),
        ("access_token", "synthetic-secret"),
        ("refresh_token", "synthetic-secret"),
        ("session_token", 12345),
        ("csrf_token", "synthetic-secret"),
        ("session_tokens", 2),
        ("id_token", 42),
        ("max_total_tokens", "synthetic-secret"),
        ("max_total_tokens", True),
        ("max_total_tokens", 1.5),
        ("max_total_tokens", [1]),
        ("total_tokens", {"value": 1}),
        ("Max_Total_Tokens", 10),
        ("max-total-tokens", 10),
        ("max_total_tokens_secret", 10),
        ("total_tokens_api_key", 10),
        ("api_key", 10),
        ("password", 10),
        ("cookie_token", 10),
        ("cookie", "sia_operator_session=synthetic"),
        ("Set-Cookie", "sia_operator_session=synthetic"),
        ("bearer_tokens", 10),
    ],
)
def test_other_token_fields_stay_redacted(
    tmp_path: Path,
    key: str,
    value: JsonValue,
) -> None:
    log_path = tmp_path / "agent-audit.jsonl"
    JsonlAuditLogger(log_path).write(
        AuditEvent(
            run_id="RUN-0001",
            step=1,
            event_type=AuditEventType.MODEL_REQUEST,
            details={key: value},
        )
    )

    details = json.loads(log_path.read_text(encoding="utf-8"))["details"]

    assert details[key] == REDACTED_VALUE


def test_audit_rejects_non_finite_numbers(tmp_path: Path) -> None:
    logger = JsonlAuditLogger(tmp_path / "audit.jsonl")

    with pytest.raises(AuditLoggingError):
        logger.write(
            AuditEvent(
                run_id="RUN-0001",
                step=0,
                event_type=AuditEventType.RUN_STARTED,
                details={"x": float("nan")},
            )
        )
