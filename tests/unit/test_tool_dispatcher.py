import json
from pathlib import Path

from secure_ioc_agent.audit.jsonl_logger import (
    JsonlAuditLogger,
)
from secure_ioc_agent.audit.models import JsonValue
from secure_ioc_agent.harness.tool_dispatcher import (
    ToolDispatcher,
    ToolDispatchStatus,
    ToolExecutionResult,
)
from secure_ioc_agent.providers.tool_models import (
    ModelToolCall,
    ModelToolDefinition,
)


class FakeToolExecutor:
    """Record deterministic tool executions."""

    def __init__(
        self,
        result: ToolExecutionResult,
    ) -> None:
        self._result = result
        self.calls: list[
            tuple[str, dict[str, JsonValue]]
        ] = []

    def execute(
        self,
        tool_name: str,
        arguments: dict[str, JsonValue],
    ) -> ToolExecutionResult:
        self.calls.append(
            (
                tool_name,
                arguments,
            )
        )

        return self._result


class FakeConfirmationProvider:
    """Return one deterministic human-confirmation decision."""

    def __init__(
        self,
        confirmed: bool,
    ) -> None:
        self._confirmed = confirmed
        self.calls: list[
            tuple[str, dict[str, JsonValue]]
        ] = []

    def confirm(
        self,
        tool_name: str,
        arguments: dict[str, JsonValue],
    ) -> bool:
        self.calls.append(
            (
                tool_name,
                arguments,
            )
        )

        return self._confirmed


def create_definition(
    name: str,
    requires_confirmation: bool,
) -> ModelToolDefinition:
    """Create one strict synthetic tool definition."""
    return ModelToolDefinition(
        name=name,
        description=f"Synthetic tool {name}.",
        input_schema={
            "type": "object",
            "properties": {
                "request_id": {
                    "type": "string",
                },
            },
            "required": [
                "request_id",
            ],
            "additionalProperties": False,
        },
        requires_confirmation=requires_confirmation,
    )


def create_call(
    name: str,
) -> ModelToolCall:
    """Create one synthetic model tool call."""
    return ModelToolCall(
        call_id="CALL-0001",
        name=name,
        arguments={
            "request_id": "REQ-0001",
        },
    )


def read_event_names(
    log_path: Path,
) -> list[str]:
    """Read event names from one JSONL audit file."""
    return [
        str(json.loads(line)["event"])
        for line in log_path.read_text(
            encoding="utf-8"
        ).splitlines()
    ]


def test_executes_read_tool_without_confirmation(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "audit.jsonl"
    executor = FakeToolExecutor(
        ToolExecutionResult(
            success=True,
            content='{"request_id":"REQ-0001"}',
            structured_content={
                "request_id": "REQ-0001",
            },
            duration_ms=15,
        )
    )
    confirmation = FakeConfirmationProvider(
        confirmed=False
    )
    dispatcher = ToolDispatcher(
        tool_definitions=(
            create_definition(
                name="get_validation_request",
                requires_confirmation=False,
            ),
        ),
        executor=executor,
        confirmation_provider=confirmation,
        audit_logger=JsonlAuditLogger(log_path),
    )

    result = dispatcher.dispatch(
        run_id="RUN-0001",
        step=1,
        tool_call=create_call(
            "get_validation_request"
        ),
    )

    assert result.status is ToolDispatchStatus.SUCCEEDED
    assert result.requires_confirmation is False
    assert len(executor.calls) == 1
    assert confirmation.calls == []

    assert read_event_names(log_path) == [
        "TOOL_CALL_REQUESTED",
        "TOOL_RESULT",
    ]


def test_executes_write_tool_after_confirmation(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "audit.jsonl"
    executor = FakeToolExecutor(
        ToolExecutionResult(
            success=True,
            content='{"plan_id":"PLAN-0001"}',
            structured_content={
                "plan_id": "PLAN-0001",
            },
            duration_ms=20,
        )
    )
    confirmation = FakeConfirmationProvider(
        confirmed=True
    )
    dispatcher = ToolDispatcher(
        tool_definitions=(
            create_definition(
                name="create_decision_plan",
                requires_confirmation=True,
            ),
        ),
        executor=executor,
        confirmation_provider=confirmation,
        audit_logger=JsonlAuditLogger(log_path),
    )

    result = dispatcher.dispatch(
        run_id="RUN-0001",
        step=2,
        tool_call=create_call(
            "create_decision_plan"
        ),
    )

    assert result.status is ToolDispatchStatus.SUCCEEDED
    assert result.requires_confirmation is True
    assert len(confirmation.calls) == 1
    assert len(executor.calls) == 1

    assert read_event_names(log_path) == [
        "TOOL_CALL_REQUESTED",
        "TOOL_CONFIRMATION_REQUESTED",
        "TOOL_CONFIRMATION_GRANTED",
        "TOOL_RESULT",
    ]


def test_denies_write_tool_without_execution(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "audit.jsonl"
    executor = FakeToolExecutor(
        ToolExecutionResult(
            success=True,
            content="Should not execute",
            structured_content=None,
            duration_ms=10,
        )
    )
    confirmation = FakeConfirmationProvider(
        confirmed=False
    )
    dispatcher = ToolDispatcher(
        tool_definitions=(
            create_definition(
                name="apply_approved_decision_plan",
                requires_confirmation=True,
            ),
        ),
        executor=executor,
        confirmation_provider=confirmation,
        audit_logger=JsonlAuditLogger(log_path),
    )

    result = dispatcher.dispatch(
    run_id="RUN-0001",
    step=3,
    tool_call=create_call(
        "apply_approved_decision_plan"
    ),
)

    assert result.status is ToolDispatchStatus.DENIED
    assert executor.calls == []
    assert len(confirmation.calls) == 1

    assert read_event_names(log_path) == [
        "TOOL_CALL_REQUESTED",
        "TOOL_CONFIRMATION_REQUESTED",
        "TOOL_CONFIRMATION_DENIED",
        "TOOL_RESULT",
    ]


def test_rejects_unavailable_tool(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "audit.jsonl"
    executor = FakeToolExecutor(
        ToolExecutionResult(
            success=True,
            content="Should not execute",
            structured_content=None,
            duration_ms=10,
        )
    )
    confirmation = FakeConfirmationProvider(
        confirmed=True
    )
    dispatcher = ToolDispatcher(
        tool_definitions=(
            create_definition(
                name="get_validation_request",
                requires_confirmation=False,
            ),
        ),
        executor=executor,
        confirmation_provider=confirmation,
        audit_logger=JsonlAuditLogger(log_path),
    )

    result = dispatcher.dispatch(
        run_id="RUN-0001",
        step=1,
        tool_call=create_call(
            "execute_sql"
        ),
    )

    assert result.status is (
        ToolDispatchStatus.TOOL_NOT_AVAILABLE
    )
    assert result.error_type == "ToolNotAvailableError"
    assert executor.calls == []
    assert confirmation.calls == []

    assert read_event_names(log_path) == [
        "TOOL_CALL_REQUESTED",
        "TOOL_ERROR",
    ]


def test_normalizes_failed_tool_result(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "audit.jsonl"
    executor = FakeToolExecutor(
        ToolExecutionResult(
            success=False,
            content="Validation request not found",
            structured_content=None,
            duration_ms=8,
            error_type="ToolError",
        )
    )
    dispatcher = ToolDispatcher(
        tool_definitions=(
            create_definition(
                name="get_validation_request",
                requires_confirmation=False,
            ),
        ),
        executor=executor,
        confirmation_provider=FakeConfirmationProvider(
            confirmed=True
        ),
        audit_logger=JsonlAuditLogger(log_path),
    )

    result = dispatcher.dispatch(
        run_id="RUN-0001",
        step=1,
        tool_call=create_call(
            "get_validation_request"
        ),
    )

    assert result.status is ToolDispatchStatus.FAILED
    assert result.error_type == "ToolError"

    assert read_event_names(log_path) == [
        "TOOL_CALL_REQUESTED",
        "TOOL_ERROR",
    ]