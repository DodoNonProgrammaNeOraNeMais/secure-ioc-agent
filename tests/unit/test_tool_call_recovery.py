"""Bounded recovery from malformed tool calls in one model response."""

import json
from pathlib import Path

import pytest

from secure_ioc_agent.audit.jsonl_logger import (
    JsonlAuditLogger,
)
from secure_ioc_agent.audit.models import JsonValue
from secure_ioc_agent.harness.tool_agent_loop import (
    MAX_RECOVERABLE_RETRIES,
    ToolAgentConfiguration,
    ToolAgentStopReason,
    ToolAwareAgentHarness,
)
from secure_ioc_agent.harness.tool_dispatcher import (
    ToolDispatcher,
    ToolExecutionResult,
)
from secure_ioc_agent.providers.models import (
    ModelProviderConnectionError,
)
from secure_ioc_agent.providers.qwen_tool_client import (
    MAX_TOOL_CALLS_PER_RESPONSE,
    _parse_tool_response,
)
from secure_ioc_agent.providers.tool_models import (
    ModelToolDefinition,
    RecoverableToolCallError,
    RecoverableToolCallReason,
    ToolCallingModelResponse,
    ToolCallingProviderError,
    ToolConversationMessage,
)

TOOL_NAME = "get_validation_request"
SECRET_MARKER = "MARKER-DO-NOT-ECHO"


class RawResponseProvider:
    """Parse scripted raw HTTP bodies with the real response parser."""

    def __init__(
        self,
        raw_responses: list[bytes | Exception],
    ) -> None:
        self._raw_responses = raw_responses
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
        raw = self._raw_responses[len(self.calls) - 1]

        if isinstance(raw, Exception):
            raise raw

        return _parse_tool_response(
            raw_response=raw,
            duration_ms=5,
        )


class RecordingExecutor:
    """Record every executed tool call."""

    def __init__(self) -> None:
        self.executed: list[str] = []

    def execute(
        self,
        tool_name: str,
        arguments: dict[str, JsonValue],
    ) -> ToolExecutionResult:
        self.executed.append(tool_name)
        return ToolExecutionResult(
            success=True,
            content=json.dumps(
                {"request_id": arguments["request_id"]}
            ),
            structured_content={
                "request_id": arguments["request_id"],
            },
            duration_ms=1,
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


def create_definition() -> ModelToolDefinition:
    """Create one synthetic read-only tool definition."""
    return ModelToolDefinition(
        name=TOOL_NAME,
        description="Read one validation request.",
        input_schema={
            "type": "object",
            "properties": {
                "request_id": {"type": "string"},
            },
            "required": ["request_id"],
            "additionalProperties": False,
        },
        requires_confirmation=False,
    )


def raw_tool_calls(
    arguments: list[str],
    call_ids: list[str] | None = None,
) -> bytes:
    """Encode one raw OpenAI-compatible tool-call response."""
    ids = call_ids or [
        f"CALL-{index:04d}"
        for index in range(len(arguments))
    ]

    return json.dumps(
        {
            "model": "synthetic-model",
            "choices": [
                {
                    "message": {
                        "content": None,
                        "tool_calls": [
                            {
                                "id": call_id,
                                "type": "function",
                                "function": {
                                    "name": TOOL_NAME,
                                    "arguments": raw_arguments,
                                },
                            }
                            for call_id, raw_arguments in zip(
                                ids,
                                arguments,
                                strict=True,
                            )
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "usage": {
                "prompt_tokens": 3,
                "completion_tokens": 2,
                "total_tokens": 5,
            },
        }
    ).encode("utf-8")


def raw_text(content: str) -> bytes:
    """Encode one raw final-text response."""
    return json.dumps(
        {
            "model": "synthetic-model",
            "choices": [
                {
                    "message": {"content": content},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": 3,
                "completion_tokens": 2,
                "total_tokens": 5,
            },
        }
    ).encode("utf-8")


VALID_ARGUMENTS = '{"request_id":"REQ-0001"}'
INVALID_ARGUMENTS = (
    '{"request_id":"REQ-0001", ' + SECRET_MARKER
)


def create_harness(
    tmp_path: Path,
    provider: RawResponseProvider,
    executor: RecordingExecutor,
    configuration: ToolAgentConfiguration | None = None,
) -> ToolAwareAgentHarness:
    """Create one harness with a recording executor."""
    audit_logger = JsonlAuditLogger(
        tmp_path / "agent.jsonl"
    )
    dispatcher = ToolDispatcher(
        tool_definitions=(create_definition(),),
        executor=executor,
        confirmation_provider=AllowConfirmation(),
        audit_logger=audit_logger,
    )
    return ToolAwareAgentHarness(
        provider=provider,
        dispatcher=dispatcher,
        audit_logger=audit_logger,
        configuration=configuration,
    )


def read_events(tmp_path: Path) -> list[dict[str, JsonValue]]:
    """Read all audit events written by the harness."""
    return [
        json.loads(line)
        for line in (tmp_path / "agent.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]


# Provider classification


@pytest.mark.parametrize(
    "arguments",
    [
        "not json",
        "[]",
        "null",
        '{"request_id":"A","request_id":"B"}',
        INVALID_ARGUMENTS,
    ],
)
def test_invalid_arguments_are_recoverable(
    arguments: str,
) -> None:
    with pytest.raises(RecoverableToolCallError) as caught:
        _parse_tool_response(
            raw_response=raw_tool_calls([arguments]),
            duration_ms=1,
        )

    assert caught.value.reason is (
        RecoverableToolCallReason.INVALID_TOOL_ARGUMENTS
    )
    assert SECRET_MARKER not in str(caught.value)


def test_too_many_tool_calls_are_recoverable() -> None:
    with pytest.raises(RecoverableToolCallError) as caught:
        _parse_tool_response(
            raw_response=raw_tool_calls(
                [VALID_ARGUMENTS]
                * (MAX_TOOL_CALLS_PER_RESPONSE + 1)
            ),
            duration_ms=1,
        )

    assert caught.value.reason is (
        RecoverableToolCallReason.TOO_MANY_TOOL_CALLS
    )
    assert caught.value.limit == MAX_TOOL_CALLS_PER_RESPONSE


def test_duplicate_call_ids_stay_fatal_with_bad_arguments() -> None:
    with pytest.raises(ToolCallingProviderError) as caught:
        _parse_tool_response(
            raw_response=raw_tool_calls(
                [INVALID_ARGUMENTS, VALID_ARGUMENTS],
                call_ids=["CALL-0001", "CALL-0001"],
            ),
            duration_ms=1,
        )

    assert not isinstance(
        caught.value,
        RecoverableToolCallError,
    )


def test_invalid_http_json_stays_fatal() -> None:
    with pytest.raises(ToolCallingProviderError) as caught:
        _parse_tool_response(
            raw_response=b"{not json",
            duration_ms=1,
        )

    assert not isinstance(
        caught.value,
        RecoverableToolCallError,
    )


# Harness recovery


def test_invalid_arguments_then_valid_response_completes(
    tmp_path: Path,
) -> None:
    provider = RawResponseProvider(
        [
            raw_tool_calls(
                [VALID_ARGUMENTS, INVALID_ARGUMENTS]
            ),
            raw_tool_calls([VALID_ARGUMENTS]),
            raw_text("Richiesta letta."),
        ]
    )
    executor = RecordingExecutor()
    harness = create_harness(tmp_path, provider, executor)

    result = harness.run(
        run_id="RUN-0001",
        user_request="Leggi la richiesta.",
        system_prompt="Usa gli strumenti.",
    )

    assert result.completed is True
    assert result.stop_reason is ToolAgentStopReason.COMPLETED
    assert result.iterations == 3
    assert result.tool_call_count == 1
    assert executor.executed == [TOOL_NAME]

    second_request = provider.calls[1]
    correction = second_request[-1]

    assert correction.role == "user"
    assert correction.content is not None
    assert "nessuna azione" in correction.content
    assert SECRET_MARKER not in correction.content
    assert all(
        message.role != "assistant"
        for message in second_request
    )

    events = read_events(tmp_path)
    rejected = [
        event
        for event in events
        if event["event"] == "MODEL_RESPONSE_REJECTED"
    ]

    assert len(rejected) == 1
    assert rejected[0]["step"] == 1
    assert rejected[0]["details"] == {
        "reason": "INVALID_TOOL_ARGUMENTS",
        "retry": 1,
        "max_retries": MAX_RECOVERABLE_RETRIES,
    }
    assert SECRET_MARKER not in (
        tmp_path / "agent.jsonl"
    ).read_text(encoding="utf-8")


def test_three_invalid_responses_end_with_provider_error(
    tmp_path: Path,
) -> None:
    provider = RawResponseProvider(
        [
            raw_tool_calls([INVALID_ARGUMENTS]),
            raw_tool_calls([VALID_ARGUMENTS, "[]"]),
            raw_tool_calls([INVALID_ARGUMENTS]),
            raw_text("Non deve essere richiesto."),
        ]
    )
    executor = RecordingExecutor()
    harness = create_harness(tmp_path, provider, executor)

    result = harness.run(
        run_id="RUN-0002",
        user_request="Leggi la richiesta.",
        system_prompt="Usa gli strumenti.",
    )

    assert result.completed is False
    assert result.stop_reason is (
        ToolAgentStopReason.PROVIDER_ERROR
    )
    assert result.iterations == 3
    assert result.tool_call_count == 0
    assert result.last_error_type == "RecoverableToolCallError"
    assert executor.executed == []
    assert len(provider.calls) == 3

    events = read_events(tmp_path)
    event_types = [event["event"] for event in events]

    assert event_types.count("MODEL_RESPONSE_REJECTED") == (
        MAX_RECOVERABLE_RETRIES
    )
    assert event_types[-1] == "RUN_FAILED"
    assert "TOOL_CALL_REQUESTED" not in event_types
    assert SECRET_MARKER not in (
        tmp_path / "agent.jsonl"
    ).read_text(encoding="utf-8")


def test_too_many_tool_calls_executes_none_and_retries(
    tmp_path: Path,
) -> None:
    provider = RawResponseProvider(
        [
            raw_tool_calls(
                [VALID_ARGUMENTS]
                * (MAX_TOOL_CALLS_PER_RESPONSE + 1)
            ),
            raw_text("Ripeto con meno chiamate."),
        ]
    )
    executor = RecordingExecutor()
    harness = create_harness(tmp_path, provider, executor)

    result = harness.run(
        run_id="RUN-0003",
        user_request="Leggi la richiesta.",
        system_prompt="Usa gli strumenti.",
    )

    assert result.completed is True
    assert result.iterations == 2
    assert result.tool_call_count == 0
    assert executor.executed == []

    correction = provider.calls[1][-1]

    assert correction.role == "user"
    assert correction.content is not None
    assert str(MAX_TOOL_CALLS_PER_RESPONSE) in correction.content
    assert "nessuna azione" in correction.content

    rejected = [
        event
        for event in read_events(tmp_path)
        if event["event"] == "MODEL_RESPONSE_REJECTED"
    ]

    assert len(rejected) == 1
    assert rejected[0]["details"] == {
        "reason": "TOO_MANY_TOOL_CALLS",
        "retry": 1,
        "max_retries": MAX_RECOVERABLE_RETRIES,
    }


def test_retry_counts_toward_iteration_limit(
    tmp_path: Path,
) -> None:
    provider = RawResponseProvider(
        [
            raw_tool_calls([INVALID_ARGUMENTS]),
            raw_text("Non deve essere richiesto."),
        ]
    )
    executor = RecordingExecutor()
    harness = create_harness(
        tmp_path,
        provider,
        executor,
        configuration=ToolAgentConfiguration(
            max_iterations=1,
        ),
    )

    result = harness.run(
        run_id="RUN-0004",
        user_request="Leggi la richiesta.",
        system_prompt="Usa gli strumenti.",
    )

    assert result.stop_reason is (
        ToolAgentStopReason.MAX_ITERATIONS_REACHED
    )
    assert len(provider.calls) == 1
    assert executor.executed == []


@pytest.mark.parametrize(
    "error",
    [
        ModelProviderConnectionError(
            "Local model endpoint is unavailable"
        ),
        ToolCallingProviderError(
            "Duplicate tool call ID: CALL-0001"
        ),
    ],
)
def test_other_provider_errors_stay_fatal(
    tmp_path: Path,
    error: Exception,
) -> None:
    provider = RawResponseProvider(
        [error, raw_text("Non deve essere richiesto.")]
    )
    executor = RecordingExecutor()
    harness = create_harness(tmp_path, provider, executor)

    result = harness.run(
        run_id="RUN-0005",
        user_request="Leggi la richiesta.",
        system_prompt="Usa gli strumenti.",
    )

    assert result.stop_reason is (
        ToolAgentStopReason.PROVIDER_ERROR
    )
    assert result.iterations == 1
    assert len(provider.calls) == 1
    assert "MODEL_RESPONSE_REJECTED" not in [
        event["event"] for event in read_events(tmp_path)
    ]


# Token accounting for rejected responses


def test_recoverable_error_carries_usage_when_present() -> None:
    with pytest.raises(RecoverableToolCallError) as caught:
        _parse_tool_response(
            raw_response=raw_tool_calls([INVALID_ARGUMENTS]),
            duration_ms=1,
        )

    usage = caught.value.usage

    assert usage is not None
    assert (
        usage.input_tokens,
        usage.output_tokens,
        usage.total_tokens,
    ) == (3, 2, 5)


def test_recoverable_error_without_usage_has_none() -> None:
    payload = json.loads(raw_tool_calls([INVALID_ARGUMENTS]))
    del payload["usage"]

    with pytest.raises(RecoverableToolCallError) as caught:
        _parse_tool_response(
            raw_response=json.dumps(payload).encode("utf-8"),
            duration_ms=1,
        )

    assert caught.value.usage is None


def test_rejected_response_tokens_count_toward_run_total(
    tmp_path: Path,
) -> None:
    provider = RawResponseProvider(
        [
            raw_tool_calls([INVALID_ARGUMENTS]),
            raw_tool_calls([VALID_ARGUMENTS]),
            raw_text("Richiesta letta."),
        ]
    )
    harness = create_harness(
        tmp_path,
        provider,
        RecordingExecutor(),
    )

    result = harness.run(
        run_id="RUN-0006",
        user_request="Leggi la richiesta.",
        system_prompt="Usa gli strumenti.",
    )

    assert result.completed is True
    assert result.token_usage.input_tokens == 9
    assert result.token_usage.output_tokens == 6
    assert result.token_usage.total_tokens == 15

    events = read_events(tmp_path)
    rejected = [
        event
        for event in events
        if event["event"] == "MODEL_RESPONSE_REJECTED"
    ]

    assert len(rejected) == 1
    assert rejected[0]["input_tokens"] == 3
    assert rejected[0]["output_tokens"] == 2
    assert rejected[0]["total_tokens"] == 5

    completed = next(
        event
        for event in events
        if event["event"] == "RUN_COMPLETED"
    )
    summed = sum(
        int(str(event["total_tokens"]))
        for event in events
        if event["event"]
        in {"MODEL_RESPONSE", "MODEL_RESPONSE_REJECTED"}
    )

    assert completed["total_tokens"] == summed == 15


def test_final_rejection_tokens_are_recorded_on_failure(
    tmp_path: Path,
) -> None:
    provider = RawResponseProvider(
        [raw_tool_calls([INVALID_ARGUMENTS])] * 3
    )
    harness = create_harness(
        tmp_path,
        provider,
        RecordingExecutor(),
    )

    result = harness.run(
        run_id="RUN-0007",
        user_request="Leggi la richiesta.",
        system_prompt="Usa gli strumenti.",
    )

    assert result.stop_reason is (
        ToolAgentStopReason.PROVIDER_ERROR
    )
    assert result.token_usage.total_tokens == 15

    model_error = next(
        event
        for event in read_events(tmp_path)
        if event["event"] == "MODEL_ERROR"
    )

    assert model_error["total_tokens"] == 5
