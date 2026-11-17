"""Provider-independent structured audit event models."""

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import TypeAlias

JsonPrimitive: TypeAlias = (
    str | int | float | bool | None
)
JsonValue: TypeAlias = (
    JsonPrimitive
    | list["JsonValue"]
    | dict[str, "JsonValue"]
)


class AuditEventType(StrEnum):
    """Supported structured audit event types."""

    RUN_STARTED = "RUN_STARTED"
    RUN_COMPLETED = "RUN_COMPLETED"
    RUN_FAILED = "RUN_FAILED"
    RUN_CANCELLED = "RUN_CANCELLED"
    MODEL_REQUEST = "MODEL_REQUEST"
    MODEL_RESPONSE = "MODEL_RESPONSE"
    MODEL_ERROR = "MODEL_ERROR"
    MODEL_RESPONSE_REJECTED = "MODEL_RESPONSE_REJECTED"
    TOOL_CALL_REQUESTED = "TOOL_CALL_REQUESTED"
    TOOL_CONFIRMATION_REQUESTED = (
        "TOOL_CONFIRMATION_REQUESTED"
    )
    TOOL_CONFIRMATION_GRANTED = (
        "TOOL_CONFIRMATION_GRANTED"
    )
    TOOL_CONFIRMATION_DENIED = (
        "TOOL_CONFIRMATION_DENIED"
    )
    TOOL_RESULT = "TOOL_RESULT"
    TOOL_ERROR = "TOOL_ERROR"
    STOP_CONDITION = "STOP_CONDITION"
    LOGIN_SUCCEEDED = "LOGIN_SUCCEEDED"
    LOGIN_FAILED = "LOGIN_FAILED"
    ACCOUNT_LOCKED = "ACCOUNT_LOCKED"
    SESSIONS_CLOSED_BY_LOCK = "SESSIONS_CLOSED_BY_LOCK"
    LOGOUT = "LOGOUT"
    SESSION_EXPIRED = "SESSION_EXPIRED"
    PLAN_DECISION_RECORDED = "PLAN_DECISION_RECORDED"
    PLAN_DECISION_REJECTED = "PLAN_DECISION_REJECTED"
    # Demonstration simulator (outside the system, never used by the agent).
    VALIDATION_REQUEST_CREATED = "VALIDATION_REQUEST_CREATED"
    OUTBOUND_EMAIL_WRITTEN = "OUTBOUND_EMAIL_WRITTEN"
    CUSTOMER_REPLY_DRAFTED = "CUSTOMER_REPLY_DRAFTED"
    CUSTOMER_REPLY_DELIVERED = "CUSTOMER_REPLY_DELIVERED"


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """One immutable event written to the structured audit log."""

    run_id: str
    step: int
    event_type: AuditEventType
    timestamp: datetime = field(
        default_factory=lambda: datetime.now(UTC)
    )
    success: bool | None = None
    duration_ms: int | None = None
    provider: str | None = None
    model: str | None = None
    tool_name: str | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    total_tokens: int | None = None
    error_type: str | None = None
    details: dict[str, JsonValue] = field(
        default_factory=dict
    )