"""Controlled dispatch of model-requested tool calls."""

import json
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, runtime_checkable

from secure_ioc_agent.audit.jsonl_logger import (
    JsonlAuditLogger,
    audit_value,
)
from secure_ioc_agent.audit.models import (
    AuditEvent,
    AuditEventType,
    JsonValue,
)
from secure_ioc_agent.providers.tool_models import (
    ModelToolCall,
    ModelToolDefinition,
)

MAX_TOOL_RESULT_CHARACTERS = 262_144


class ToolDispatchStatus(StrEnum):
    """Possible outcomes of one controlled tool dispatch."""

    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    DENIED = "DENIED"
    TOOL_NOT_AVAILABLE = "TOOL_NOT_AVAILABLE"


@dataclass(frozen=True, slots=True)
class ToolExecutionResult:
    """Provider-independent result returned by a tool executor."""

    success: bool
    content: str
    structured_content: dict[str, JsonValue] | None
    duration_ms: int
    error_type: str | None = None


@dataclass(frozen=True, slots=True)
class ToolDispatchResult:
    """Normalized outcome returned to the agent harness."""

    call_id: str
    tool_name: str
    status: ToolDispatchStatus
    content: str
    structured_content: dict[str, JsonValue] | None
    duration_ms: int
    requires_confirmation: bool
    error_type: str | None


@runtime_checkable
class ToolExecutor(Protocol):
    """Replaceable executor for one validated tool call."""

    def execute(
        self,
        tool_name: str,
        arguments: dict[str, JsonValue],
    ) -> ToolExecutionResult:
        """Execute one known tool and return a normalized result."""
        ...


@runtime_checkable
class ToolConfirmationProvider(Protocol):
    """Human confirmation boundary for write-capable tools."""

    def confirm(
        self,
        tool_name: str,
        arguments: dict[str, JsonValue],
    ) -> bool:
        """Return whether the human approved one specific tool call."""
        ...


class ToolDispatcher:
    """Validate, confirm, execute and audit model-requested tools."""

    def __init__(
        self,
        tool_definitions: tuple[
            ModelToolDefinition,
            ...,
        ],
        executor: ToolExecutor,
        confirmation_provider: ToolConfirmationProvider,
        audit_logger: JsonlAuditLogger,
    ) -> None:
        self._tool_definitions = _build_tool_inventory(
            tool_definitions
        )
        self._executor = executor
        self._confirmation_provider = confirmation_provider
        self._audit_logger = audit_logger

    @property
    def tool_definitions(
        self,
    ) -> tuple[ModelToolDefinition, ...]:
        """Return the immutable inventory exposed to the model."""
        return tuple(
            self._tool_definitions.values()
        )

    def dispatch(
        self,
        run_id: str,
        step: int,
        tool_call: ModelToolCall,
    ) -> ToolDispatchResult:
        """Dispatch one model-requested tool under policy controls."""
        validated_run_id = _validate_run_id(run_id)
        validated_step = _validate_step(step)

        definition = self._tool_definitions.get(
            tool_call.name
        )

        self._audit_logger.write(
            AuditEvent(
                run_id=validated_run_id,
                step=validated_step,
                event_type=(
                    AuditEventType.TOOL_CALL_REQUESTED
                ),
                tool_name=tool_call.name,
                details={
                    "call_id": tool_call.call_id,
                    "arguments": audit_value(tool_call.arguments),
                },
            )
        )

        if definition is None:
            unavailable_result = ToolDispatchResult(
                call_id=tool_call.call_id,
                tool_name=tool_call.name,
                status=(
                    ToolDispatchStatus.TOOL_NOT_AVAILABLE
                ),
                content=(
                    f"Tool not available: {tool_call.name}"
                ),
                structured_content=None,
                duration_ms=0,
                requires_confirmation=False,
                error_type="ToolNotAvailableError",
            )

            self._write_error_event(
                run_id=validated_run_id,
                step=validated_step,
                result=unavailable_result,
            )

            return unavailable_result

        if definition.requires_confirmation:
            self._audit_logger.write(
                AuditEvent(
                    run_id=validated_run_id,
                    step=validated_step,
                    event_type=(
                        AuditEventType
                        .TOOL_CONFIRMATION_REQUESTED
                    ),
                    tool_name=definition.name,
                    details={
                        "call_id": tool_call.call_id,
                        "arguments": audit_value(
                            tool_call.arguments
                        ),
                    },
                )
            )

            confirmed = self._confirmation_provider.confirm(
                tool_name=definition.name,
                arguments=tool_call.arguments,
            )

            confirmation_event = (
                AuditEventType.TOOL_CONFIRMATION_GRANTED
                if confirmed
                else AuditEventType.TOOL_CONFIRMATION_DENIED
            )

            self._audit_logger.write(
                AuditEvent(
                    run_id=validated_run_id,
                    step=validated_step,
                    event_type=confirmation_event,
                    success=confirmed,
                    tool_name=definition.name,
                    details={
                        "call_id": tool_call.call_id,
                    },
                )
            )

            if not confirmed:
                denied_result = ToolDispatchResult(
                    call_id=tool_call.call_id,
                    tool_name=definition.name,
                    status=ToolDispatchStatus.DENIED,
                    content=(
                        "Tool execution denied by the human "
                        "operator"
                    ),
                    structured_content=None,
                    duration_ms=0,
                    requires_confirmation=True,
                    error_type=None,
                )

                self._audit_logger.write(
                    AuditEvent(
                        run_id=validated_run_id,
                        step=validated_step,
                        event_type=AuditEventType.TOOL_RESULT,
                        success=False,
                        tool_name=definition.name,
                        details={
                            "call_id": tool_call.call_id,
                            "status": (
                                denied_result.status.value
                            ),
                        },
                    )
                )

                return denied_result

        # The executor is a replaceable boundary. Normalize unexpected
        # implementation failures instead of crashing the harness run.
        try:
            execution_result = self._executor.execute(
                tool_name=definition.name,
                arguments=tool_call.arguments,
            )
        except Exception as exc:  # noqa: BLE001
            failed_result = ToolDispatchResult(
                call_id=tool_call.call_id,
                tool_name=definition.name,
                status=ToolDispatchStatus.FAILED,
                content="Tool executor failed unexpectedly",
                structured_content=None,
                duration_ms=0,
                requires_confirmation=(
                    definition.requires_confirmation
                ),
                error_type=type(exc).__name__,
            )

            self._write_error_event(
                run_id=validated_run_id,
                step=validated_step,
                result=failed_result,
            )

            return failed_result

        try:
            normalized_result = _normalize_execution_result(
                call=tool_call,
                definition=definition,
                execution_result=execution_result,
            )
        except ValueError as exc:
            invalid_result = ToolDispatchResult(
                call_id=tool_call.call_id,
                tool_name=definition.name,
                status=ToolDispatchStatus.FAILED,
                content="Tool executor returned an invalid result",
                structured_content=None,
                duration_ms=0,
                requires_confirmation=(
                    definition.requires_confirmation
                ),
                error_type=type(exc).__name__,
            )

            self._write_error_event(
                run_id=validated_run_id,
                step=validated_step,
                result=invalid_result,
            )

            return invalid_result

        event_type = (
            AuditEventType.TOOL_RESULT
            if normalized_result.status
            is ToolDispatchStatus.SUCCEEDED
            else AuditEventType.TOOL_ERROR
        )

        self._audit_logger.write(
            AuditEvent(
                run_id=validated_run_id,
                step=validated_step,
                event_type=event_type,
                success=(
                    normalized_result.status
                    is ToolDispatchStatus.SUCCEEDED
                ),
                duration_ms=normalized_result.duration_ms,
                tool_name=normalized_result.tool_name,
                error_type=normalized_result.error_type,
                details={
                    "call_id": normalized_result.call_id,
                    "status": normalized_result.status.value,
                    # One copy only: structured content when present,
                    # otherwise the text content, summarized if large.
                    "result": audit_value(
                        normalized_result.structured_content
                        if normalized_result.structured_content
                        is not None
                        else normalized_result.content
                    ),
                },
            )
        )

        return normalized_result

    def _write_error_event(
        self,
        run_id: str,
        step: int,
        result: ToolDispatchResult,
    ) -> None:
        """Write one normalized tool error event."""
        self._audit_logger.write(
            AuditEvent(
                run_id=run_id,
                step=step,
                event_type=AuditEventType.TOOL_ERROR,
                success=False,
                duration_ms=result.duration_ms,
                tool_name=result.tool_name,
                error_type=result.error_type,
                details={
                    "call_id": result.call_id,
                    "status": result.status.value,
                    "content": result.content,
                },
            )
        )


def _build_tool_inventory(
    tool_definitions: tuple[
        ModelToolDefinition,
        ...,
    ],
) -> dict[str, ModelToolDefinition]:
    """Build a validated name-indexed tool inventory."""
    if not tool_definitions:
        raise ValueError(
            "At least one tool definition is required"
        )

    inventory: dict[str, ModelToolDefinition] = {}

    for definition in tool_definitions:
        if not definition.name:
            raise ValueError(
                "Tool name cannot be blank"
            )

        if definition.name != definition.name.strip():
            raise ValueError(
                "Tool name must not contain whitespace"
            )

        if definition.name in inventory:
            raise ValueError(
                f"Duplicate tool name: {definition.name}"
            )

        if not definition.description:
            raise ValueError(
                "Tool description cannot be empty"
            )

        if definition.input_schema.get("type") != "object":
            raise ValueError(
                "Tool input schema must describe an object"
            )

        inventory[definition.name] = definition

    return inventory


def _normalize_execution_result(
    call: ModelToolCall,
    definition: ModelToolDefinition,
    execution_result: ToolExecutionResult,
) -> ToolDispatchResult:
    """Validate and normalize an executor result."""
    if (
        not isinstance(execution_result.duration_ms, int)
        or isinstance(execution_result.duration_ms, bool)
        or execution_result.duration_ms < 0
    ):
        raise ValueError(
            "Tool duration must be a non-negative integer"
        )

    if not execution_result.content:
        raise ValueError(
            "Tool result content cannot be empty"
        )

    if (
        len(execution_result.content)
        > MAX_TOOL_RESULT_CHARACTERS
    ):
        raise ValueError(
            "Tool result exceeds the maximum allowed size"
        )

    try:
        json.dumps(
            execution_result.structured_content,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ValueError(
            "Tool result contains a non-standard JSON value"
        ) from exc

    if (
        execution_result.success
        and execution_result.error_type is not None
    ):
        raise ValueError(
            "Successful tool result cannot contain an error type"
        )

    if (
        not execution_result.success
        and not execution_result.error_type
    ):
        raise ValueError(
            "Failed tool result must contain an error type"
        )

    status = (
        ToolDispatchStatus.SUCCEEDED
        if execution_result.success
        else ToolDispatchStatus.FAILED
    )

    return ToolDispatchResult(
        call_id=call.call_id,
        tool_name=definition.name,
        status=status,
        content=execution_result.content,
        structured_content=(
            execution_result.structured_content
        ),
        duration_ms=execution_result.duration_ms,
        requires_confirmation=(
            definition.requires_confirmation
        ),
        error_type=execution_result.error_type,
    )


def _validate_run_id(
    raw_value: str,
) -> str:
    """Validate one canonical run identifier."""
    if not raw_value or raw_value != raw_value.strip():
        raise ValueError(
            "Run ID must be non-blank without whitespace"
        )

    if len(raw_value) > 100:
        raise ValueError(
            "Run ID exceeds the maximum length"
        )

    return raw_value


def _validate_step(
    raw_value: int,
) -> int:
    """Validate one non-negative harness step."""
    if (
        not isinstance(raw_value, int)
        or isinstance(raw_value, bool)
        or raw_value < 0
    ):
        raise ValueError(
            "Harness step must be a non-negative integer"
        )

    return raw_value