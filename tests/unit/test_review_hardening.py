"""Hardening from the final independent review (V1-V7, V9)."""

import json
from pathlib import Path
from typing import Any

import pytest

from secure_ioc_agent.audit.jsonl_logger import (
    MAX_AUDIT_EVENT_BYTES,
    AuditLoggingError,
    JsonlAuditLogger,
)
from secure_ioc_agent.audit.models import (
    AuditEvent,
    AuditEventType,
    JsonValue,
)
from secure_ioc_agent.harness.tool_agent_loop import (
    ToolAgentConfiguration,
    ToolAgentStopReason,
    ToolAwareAgentHarness,
)
from secure_ioc_agent.harness.tool_dispatcher import (
    ToolDispatcher,
    ToolExecutionResult,
)
from secure_ioc_agent.providers.qwen_tool_client import (
    MAX_TOOL_NAME_CHARACTERS,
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

READ_TOOL = "leggi"
WRITE_TOOL = "scrivi"


def raw_response(
    calls: list[tuple[str, str, str]] | None = None,
    text: str | None = None,
    finish: str = "stop",
    usage: bool = True,
    completion_tokens: int = 10,
) -> bytes:
    """Encode one raw OpenAI-compatible response."""
    message: dict[str, Any] = {"content": text}

    if calls is not None:
        message["tool_calls"] = [
            {
                "id": call_id,
                "type": "function",
                "function": {"name": name, "arguments": arguments},
            }
            for call_id, name, arguments in calls
        ]

    body: dict[str, Any] = {
        "model": "synthetic-model",
        "choices": [{"message": message, "finish_reason": finish}],
    }

    if usage:
        body["usage"] = {
            "prompt_tokens": 100,
            "completion_tokens": completion_tokens,
            "total_tokens": 100 + completion_tokens,
        }

    return json.dumps(body).encode("utf-8")


class RawProvider:
    """Parse scripted raw bodies with the real response parser."""

    def __init__(self, raw_responses: list[bytes]) -> None:
        self._raw_responses = raw_responses
        self.calls: list[tuple[ToolConversationMessage, ...]] = []

    def complete_with_tools(
        self,
        messages: tuple[ToolConversationMessage, ...],
        tools: tuple[ModelToolDefinition, ...],
    ) -> ToolCallingModelResponse:
        del tools
        self.calls.append(messages)
        raw = self._raw_responses[len(self.calls) - 1]
        return _parse_tool_response(raw_response=raw, duration_ms=1)


class Executor:
    """Record executed tools and return a configurable result."""

    def __init__(
        self,
        result: ToolExecutionResult | None = None,
    ) -> None:
        self.executed: list[str] = []
        self._result = result or ToolExecutionResult(
            True, '{"ok":true}', {"ok": True}, 1
        )

    def execute(
        self,
        tool_name: str,
        arguments: dict[str, JsonValue],
    ) -> ToolExecutionResult:
        del arguments
        self.executed.append(tool_name)
        return self._result


class Confirm:
    """Approve every write."""

    def confirm(
        self,
        tool_name: str,
        arguments: dict[str, JsonValue],
    ) -> bool:
        del tool_name, arguments
        return True


TOOLS = (
    ModelToolDefinition(
        READ_TOOL, "lettura", {"type": "object", "properties": {}}, False
    ),
    ModelToolDefinition(
        WRITE_TOOL, "scrittura", {"type": "object", "properties": {}}, True
    ),
)


def run(
    tmp_path: Path,
    raw_responses: list[bytes],
    executor: Executor | None = None,
    configuration: ToolAgentConfiguration | None = None,
    logger: JsonlAuditLogger | None = None,
) -> tuple[Any, Executor, RawProvider, Path]:
    """Run the real harness and dispatcher on scripted responses."""
    audit_path = tmp_path / "audit.jsonl"
    audit_logger = logger or JsonlAuditLogger(audit_path)
    recorder = executor or Executor()
    provider = RawProvider(raw_responses)
    harness = ToolAwareAgentHarness(
        provider=provider,
        dispatcher=ToolDispatcher(TOOLS, recorder, Confirm(), audit_logger),
        audit_logger=audit_logger,
        configuration=configuration,
    )
    result = harness.run(
        run_id="RUN-REV",
        user_request="richiesta",
        system_prompt="sistema",
    )
    return result, recorder, provider, audit_path


def events(audit_path: Path) -> list[dict[str, Any]]:
    """Read audit events split on LF only."""
    return [
        json.loads(line)
        for line in audit_path.read_text(encoding="utf-8").split("\n")
        if line.strip()
    ]


def large_result() -> ToolExecutionResult:
    """Return a legitimate result of about 36 KB."""
    data: dict[str, JsonValue] = {"voci": ["x" * 100] * 350}
    return ToolExecutionResult(True, json.dumps(data), data, 1)


# V1: audit size, controlled stop on audit failure, tool name length


def test_large_read_result_is_audited_once(tmp_path: Path) -> None:
    result, executor, _, audit_path = run(
        tmp_path,
        [raw_response([("c1", READ_TOOL, "{}")]), raw_response(text="ok")],
        executor=Executor(large_result()),
    )

    assert result.stop_reason is ToolAgentStopReason.COMPLETED
    assert executor.executed == [READ_TOOL]

    tool_result = next(
        event for event in events(audit_path)
        if event["event"] == "TOOL_RESULT"
    )

    assert "content" not in tool_result["details"]
    assert "structured_content" not in tool_result["details"]
    assert tool_result["details"]["result"] == {"voci": ["x" * 100] * 350}


def test_executed_write_always_has_audited_result(tmp_path: Path) -> None:
    huge: dict[str, JsonValue] = {"voci": ["x" * 100] * 900}
    result, executor, _, audit_path = run(
        tmp_path,
        [raw_response([("c1", WRITE_TOOL, "{}")]), raw_response(text="ok")],
        executor=Executor(
            ToolExecutionResult(True, json.dumps(huge), huge, 1)
        ),
    )

    assert result.stop_reason is ToolAgentStopReason.COMPLETED
    assert executor.executed == [WRITE_TOOL]

    tool_result = next(
        event for event in events(audit_path)
        if event["event"] == "TOOL_RESULT"
    )
    summary = tool_result["details"]["result"]
    canonical = json.dumps(
        huge, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")

    assert summary["omitted"] is True
    assert summary["length"] == len(canonical)
    assert len(summary["sha256"]) == 64


class FailingAfter(JsonlAuditLogger):
    """Fail every write after the first N successful ones."""

    def __init__(self, path: Path, successes: int) -> None:
        super().__init__(path)
        self._remaining = successes

    def write(self, event: AuditEvent) -> None:
        if self._remaining <= 0:
            raise AuditLoggingError("Audit event could not be written")

        self._remaining -= 1
        super().write(event)


def test_audit_failure_mid_run_stops_in_controlled_way(
    tmp_path: Path,
) -> None:
    logger = FailingAfter(tmp_path / "audit.jsonl", successes=3)
    result, executor, provider, _ = run(
        tmp_path,
        [
            raw_response([("c1", READ_TOOL, "{}")]),
            raw_response(text="ok"),
        ],
        logger=logger,
    )

    assert result.completed is False
    assert result.stop_reason is ToolAgentStopReason.AUDIT_ERROR
    assert result.last_error_type == "AuditLoggingError"
    assert executor.executed == []
    assert len(provider.calls) == 1


def test_unwritable_audit_at_start_still_raises(tmp_path: Path) -> None:
    logger = FailingAfter(tmp_path / "audit.jsonl", successes=0)

    with pytest.raises(AuditLoggingError):
        run(tmp_path, [raw_response(text="ok")], logger=logger)


def test_overlong_tool_name_is_fatal(tmp_path: Path) -> None:
    name = "t" * (MAX_TOOL_NAME_CHARACTERS + 1)

    with pytest.raises(ToolCallingProviderError) as caught:
        _parse_tool_response(
            raw_response=raw_response([("c1", name, "{}")]), duration_ms=1
        )

    assert not isinstance(caught.value, RecoverableToolCallError)

    result, executor, _, audit_path = run(
        tmp_path,
        [raw_response([("c1", "t" * 70_000, "{}")])],
    )

    assert result.stop_reason is ToolAgentStopReason.PROVIDER_ERROR
    assert executor.executed == []
    assert events(audit_path)[-1]["event"] == "RUN_FAILED"


# V2: deep nesting


@pytest.mark.parametrize("depth", [33, 200, 600, 900, 1500, 3000])
def test_deep_arguments_are_recoverable(depth: int) -> None:
    arguments = '{"x":' + "[" * depth + "]" * depth + "}"

    with pytest.raises(RecoverableToolCallError) as caught:
        _parse_tool_response(
            raw_response=raw_response([("c1", READ_TOOL, arguments)]),
            duration_ms=1,
        )

    assert caught.value.reason is (
        RecoverableToolCallReason.INVALID_TOOL_ARGUMENTS
    )


def test_moderate_nesting_is_accepted() -> None:
    arguments = '{"x":' + "[" * 30 + "]" * 30 + "}"

    response = _parse_tool_response(
        raw_response=raw_response([("c1", READ_TOOL, arguments)]),
        duration_ms=1,
    )

    assert len(response.tool_calls) == 1


# V3: truncated output and token budget


def test_truncated_text_is_not_completed(tmp_path: Path) -> None:
    result, _, _, audit_path = run(
        tmp_path,
        [raw_response(text="Il piano è stato creato con succ", finish="length")],
    )

    assert result.completed is False
    assert result.stop_reason is ToolAgentStopReason.OUTPUT_TRUNCATED

    audit = events(audit_path)

    assert audit[-1]["event"] == "RUN_FAILED"
    assert audit[-1]["details"]["reason"] == "OUTPUT_TRUNCATED"


def test_truncated_tool_call_with_valid_json_executes(
    tmp_path: Path,
) -> None:
    result, executor, _, _ = run(
        tmp_path,
        [
            raw_response([("c1", READ_TOOL, "{}")], finish="length"),
            raw_response(text="ok"),
        ],
    )

    assert result.stop_reason is ToolAgentStopReason.COMPLETED
    assert executor.executed == [READ_TOOL]


def test_token_budget_stops_before_next_request(tmp_path: Path) -> None:
    result, executor, provider, audit_path = run(
        tmp_path,
        [
            raw_response([("c1", READ_TOOL, "{}")], completion_tokens=900),
            raw_response(text="ok"),
        ],
        configuration=ToolAgentConfiguration(max_total_tokens=1000),
    )

    assert result.stop_reason is ToolAgentStopReason.MAX_TOKENS_REACHED
    assert result.completed is False
    assert len(provider.calls) == 1
    assert executor.executed == [READ_TOOL]
    assert events(audit_path)[-1]["details"]["reason"] == (
        "MAX_TOKENS_REACHED"
    )


def test_token_budget_configuration_is_bounded() -> None:
    with pytest.raises(ValueError):
        ToolAwareAgentHarness(
            provider=RawProvider([]),
            dispatcher=ToolDispatcher(
                TOOLS, Executor(), Confirm(),
                JsonlAuditLogger(Path("unused.jsonl")),
            ),
            audit_logger=JsonlAuditLogger(Path("unused.jsonl")),
            configuration=ToolAgentConfiguration(max_total_tokens=0),
        )


# V4: NaN and Infinity


@pytest.mark.parametrize(
    "arguments",
    ['{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}'],
)
def test_non_standard_constants_are_recoverable(arguments: str) -> None:
    with pytest.raises(RecoverableToolCallError):
        _parse_tool_response(
            raw_response=raw_response([("c1", READ_TOOL, arguments)]),
            duration_ms=1,
        )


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


def test_non_finite_tool_result_is_not_sent_to_model(
    tmp_path: Path,
) -> None:
    nan_result = ToolExecutionResult(
        True, '{"x":1}', {"x": float("inf")}, 1
    )
    result, _, provider, audit_path = run(
        tmp_path,
        [raw_response([("c1", READ_TOOL, "{}")]), raw_response(text="ok")],
        executor=Executor(nan_result),
    )

    assert result.stop_reason is ToolAgentStopReason.COMPLETED
    tool_message = provider.calls[1][-1]

    assert tool_message.role == "tool"
    assert tool_message.content is not None
    assert "Infinity" not in tool_message.content
    assert "FAILED" in tool_message.content
    assert "Infinity" not in audit_path.read_text(encoding="utf-8")


# V5: call ID reused across responses


def test_call_id_reused_across_responses_is_fatal(tmp_path: Path) -> None:
    result, executor, _, _ = run(
        tmp_path,
        [
            raw_response([("call_0", READ_TOOL, "{}")]),
            raw_response([("call_0", WRITE_TOOL, "{}")]),
            raw_response(text="ok"),
        ],
    )

    assert result.stop_reason is ToolAgentStopReason.PROVIDER_ERROR
    assert executor.executed == [READ_TOOL]


# V6: run budget exceeded by one response


def test_response_over_remaining_budget_is_recoverable(
    tmp_path: Path,
) -> None:
    result, executor, provider, audit_path = run(
        tmp_path,
        [
            raw_response([(f"c{i}", READ_TOOL, "{}") for i in range(7)]),
            raw_response(text="ok"),
        ],
        configuration=ToolAgentConfiguration(max_tool_calls=6),
    )

    assert result.stop_reason is ToolAgentStopReason.COMPLETED
    assert executor.executed == []

    correction = provider.calls[1][-1]

    assert correction.role == "user"
    assert correction.content is not None
    assert "al massimo 6 chiamate" in correction.content

    rejected = [
        event for event in events(audit_path)
        if event["event"] == "MODEL_RESPONSE_REJECTED"
    ]

    assert len(rejected) == 1
    assert rejected[0]["details"]["reason"] == "TOO_MANY_TOOL_CALLS"
    assert rejected[0]["total_tokens"] is None


def test_exhausted_budget_still_stops(tmp_path: Path) -> None:
    result, executor, _, _ = run(
        tmp_path,
        [
            raw_response([("c1", READ_TOOL, "{}")]),
            raw_response([("c2", READ_TOOL, "{}")]),
            raw_response(text="ok"),
        ],
        configuration=ToolAgentConfiguration(max_tool_calls=1),
    )

    assert result.stop_reason is (
        ToolAgentStopReason.MAX_TOOL_CALLS_REACHED
    )
    assert executor.executed == [READ_TOOL]


# V7: Unicode line separators


def test_audit_lines_survive_splitlines(tmp_path: Path) -> None:
    arguments = json.dumps({"x": "a b c\u0085d"})
    _, _, _, audit_path = run(
        tmp_path,
        [raw_response([("c1", READ_TOOL, arguments)]), raw_response(text="ok")],
    )
    text = audit_path.read_text(encoding="utf-8")

    assert text.isascii()
    assert len(text.split("\n")) == len(text.splitlines()) + 1

    requested = next(
        event for event in events(audit_path)
        if event["event"] == "TOOL_CALL_REQUESTED"
    )

    assert requested["details"]["arguments"] == {"x": "a b c\u0085d"}


def test_oversized_arguments_are_summarized_in_audit(
    tmp_path: Path,
) -> None:
    arguments = json.dumps({"x": "y" * (MAX_AUDIT_EVENT_BYTES - 100)})
    result, executor, _, audit_path = run(
        tmp_path,
        [raw_response([("c1", READ_TOOL, arguments)]), raw_response(text="ok")],
    )

    assert result.stop_reason is ToolAgentStopReason.COMPLETED
    assert executor.executed == [READ_TOOL]

    requested = next(
        event for event in events(audit_path)
        if event["event"] == "TOOL_CALL_REQUESTED"
    )

    assert requested["details"]["arguments"]["omitted"] is True


# V9: rejected response without usage


def test_rejected_response_without_usage_is_fatal() -> None:
    with pytest.raises(ToolCallingProviderError) as caught:
        _parse_tool_response(
            raw_response=raw_response(
                [("c1", READ_TOOL, "not json")], usage=False
            ),
            duration_ms=1,
        )

    assert not isinstance(caught.value, RecoverableToolCallError)
