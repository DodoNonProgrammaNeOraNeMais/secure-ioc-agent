from pathlib import Path

from secure_ioc_agent.audit.jsonl_logger import (
    JsonlAuditLogger,
)
from secure_ioc_agent.audit.models import JsonValue
from secure_ioc_agent.harness.tool_agent_loop import (
    ToolAgentConfiguration,
    ToolAgentStopReason,
    ToolAwareAgentHarness,
)
from secure_ioc_agent.harness.tool_dispatcher import (
    ToolDispatcher,
    ToolExecutionResult,
)
from secure_ioc_agent.providers.models import ModelUsage
from secure_ioc_agent.providers.tool_models import (
    ModelToolCall,
    ModelToolDefinition,
    ToolCallingModelResponse,
    ToolConversationMessage,
)


class SequenceToolProvider:
    """Return deterministic tool-aware responses in sequence."""

    def __init__(
        self,
        responses: list[ToolCallingModelResponse],
    ) -> None:
        self._responses = responses
        self.calls: list[
            tuple[ToolConversationMessage, ...]
        ] = []

    def complete_with_tools(
        self,
        messages: tuple[
            ToolConversationMessage,
            ...,
        ],
        tools: tuple[ModelToolDefinition, ...],
    ) -> ToolCallingModelResponse:
        del tools
        self.calls.append(messages)

        response = self._responses[len(self.calls) - 1]
        return response


class FakeExecutor:
    """Return one deterministic successful tool result."""

    def execute(
        self,
        tool_name: str,
        arguments: dict[str, JsonValue],
    ) -> ToolExecutionResult:
        return ToolExecutionResult(
            success=True,
            content=(
                f'{{"tool":"{tool_name}",'
                f'"request_id":"{arguments["request_id"]}"}}'
            ),
            structured_content={
                "request_id": arguments["request_id"],
            },
            duration_ms=10,
        )


class AllowConfirmation:
    """Approve every confirmation request."""

    def confirm(
        self,
        tool_name: str,
        arguments: dict[str, JsonValue],
    ) -> bool:
        del tool_name, arguments
        return True


def create_definition(
    requires_confirmation: bool = False,
) -> ModelToolDefinition:
    """Create one synthetic tool definition."""
    return ModelToolDefinition(
        name="get_validation_request",
        description="Read one validation request.",
        input_schema={
            "type": "object",
            "properties": {
                "request_id": {
                    "type": "string",
                },
            },
            "required": ["request_id"],
            "additionalProperties": False,
        },
        requires_confirmation=requires_confirmation,
    )


def create_dispatcher(
    tmp_path: Path,
) -> ToolDispatcher:
    """Create one deterministic dispatcher."""
    return ToolDispatcher(
        tool_definitions=(create_definition(),),
        executor=FakeExecutor(),
        confirmation_provider=AllowConfirmation(),
        audit_logger=JsonlAuditLogger(
            tmp_path / "audit.jsonl"
        ),
    )


def create_response(
    content: str | None,
    tool_calls: tuple[ModelToolCall, ...] = (),
) -> ToolCallingModelResponse:
    """Create one synthetic provider response."""
    return ToolCallingModelResponse(
        provider="fake-provider",
        model="fake-model",
        content=content,
        tool_calls=tool_calls,
        usage=ModelUsage(
            input_tokens=10,
            output_tokens=5,
            total_tokens=15,
        ),
        duration_ms=20,
        finish_reason=(
            "tool_calls" if tool_calls else "stop"
        ),
    )


def test_completes_without_tool_call(
    tmp_path: Path,
) -> None:
    provider = SequenceToolProvider(
        [create_response("Risposta finale.")]
    )
    harness = ToolAwareAgentHarness(
        provider=provider,
        dispatcher=create_dispatcher(tmp_path),
        audit_logger=JsonlAuditLogger(
            tmp_path / "agent.jsonl"
        ),
    )

    result = harness.run(
        run_id="RUN-0001",
        user_request="Leggi la richiesta.",
        system_prompt="Usa gli strumenti disponibili.",
    )

    assert result.completed is True
    assert result.stop_reason is (
        ToolAgentStopReason.COMPLETED
    )
    assert result.iterations == 1
    assert result.tool_call_count == 0
    assert result.final_content == "Risposta finale."
    assert result.token_usage.total_tokens == 15


def test_executes_tool_then_returns_final_response(
    tmp_path: Path,
) -> None:
    tool_call = ModelToolCall(
        call_id="CALL-0001",
        name="get_validation_request",
        arguments={
            "request_id": "REQ-0001",
        },
    )
    provider = SequenceToolProvider(
        [
            create_response(
                content=None,
                tool_calls=(tool_call,),
            ),
            create_response(
                content="La richiesta REQ-0001 è disponibile."
            ),
        ]
    )
    harness = ToolAwareAgentHarness(
        provider=provider,
        dispatcher=create_dispatcher(tmp_path),
        audit_logger=JsonlAuditLogger(
            tmp_path / "agent.jsonl"
        ),
    )

    result = harness.run(
        run_id="RUN-0001",
        user_request="Leggi REQ-0001.",
        system_prompt="Usa gli strumenti disponibili.",
    )

    assert result.completed is True
    assert result.iterations == 2
    assert result.tool_call_count == 1
    assert result.token_usage.total_tokens == 30

    second_messages = provider.calls[1]

    assert second_messages[-2].role == "assistant"
    assert second_messages[-2].tool_calls == (tool_call,)
    assert second_messages[-1].role == "tool"
    assert (
        second_messages[-1].tool_call_id
        == "CALL-0001"
    )
    assert second_messages[-1].content is not None
    assert "SUCCEEDED" in second_messages[-1].content


def test_never_exceeds_tool_call_limit(
    tmp_path: Path,
) -> None:
    # A response asking for more calls than the remaining budget is
    # rejected as a whole; after the retries the run fails without
    # having executed any call.
    provider = SequenceToolProvider(
        3
        * [
            create_response(
                content=None,
                tool_calls=(
                    ModelToolCall(
                        call_id="CALL-0001",
                        name="get_validation_request",
                        arguments={
                            "request_id": "REQ-0001",
                        },
                    ),
                    ModelToolCall(
                        call_id="CALL-0002",
                        name="get_validation_request",
                        arguments={
                            "request_id": "REQ-0002",
                        },
                    ),
                ),
            )
        ]
    )
    harness = ToolAwareAgentHarness(
        provider=provider,
        dispatcher=create_dispatcher(tmp_path),
        audit_logger=JsonlAuditLogger(
            tmp_path / "agent.jsonl"
        ),
        configuration=ToolAgentConfiguration(
            max_iterations=3,
            max_tool_calls=1,
        ),
    )

    result = harness.run(
        run_id="RUN-0001",
        user_request="Leggi le richieste.",
        system_prompt="Usa gli strumenti disponibili.",
    )

    assert result.completed is False
    assert result.stop_reason is (
        ToolAgentStopReason.PROVIDER_ERROR
    )
    assert result.iterations == 3
    assert result.tool_call_count == 0