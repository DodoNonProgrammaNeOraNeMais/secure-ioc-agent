import json

import pytest
from raw_tool_responses import READ_TOOL, raw_response

from secure_ioc_agent.providers.qwen_client import (
    QwenClientConfiguration,
)
from secure_ioc_agent.providers.qwen_tool_client import (
    MAX_TOOL_CALLS_PER_RESPONSE,
    QwenToolCallingProvider,
    _parse_tool_response,
)
from secure_ioc_agent.providers.tool_models import (
    ModelToolDefinition,
    RecoverableToolCallError,
    RecoverableToolCallReason,
    ToolCallingModelProvider,
    ToolCallingProviderError,
    ToolConversationMessage,
)


def create_configuration() -> QwenClientConfiguration:
    """Create one synthetic local configuration."""
    return QwenClientConfiguration(
        base_url="http://127.0.0.1:8000",
        api_key="synthetic-test-key",
        model="synthetic-qwen-model",
        timeout_seconds=10.0,
        max_output_tokens=256,
        temperature=0.0,
    )


def create_tool() -> ModelToolDefinition:
    """Create one strict synthetic tool definition."""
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
            "required": [
                "request_id",
            ],
            "additionalProperties": False,
        },
        requires_confirmation=False,
    )


def test_provider_implements_tool_protocol() -> None:
    provider = QwenToolCallingProvider(
        create_configuration()
    )

    assert isinstance(
        provider,
        ToolCallingModelProvider,
    )


def test_parses_one_tool_call() -> None:
    raw_response = json.dumps(
        {
            "model": "synthetic-qwen-model",
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "CALL-0001",
                                "type": "function",
                                "function": {
                                    "name": (
                                        "get_validation_request"
                                    ),
                                    "arguments": (
                                        '{"request_id":"REQ-0001"}'
                                    ),
                                },
                            }
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "usage": {
                "prompt_tokens": 20,
                "completion_tokens": 10,
                "total_tokens": 30,
            },
        },
        separators=(",", ":"),
    ).encode("utf-8")

    result = _parse_tool_response(
        raw_response=raw_response,
        duration_ms=50,
    )

    assert result.provider == "openai-compatible-local"
    assert result.model == "synthetic-qwen-model"
    assert result.content is None
    assert result.finish_reason == "tool_calls"
    assert result.usage.total_tokens == 30
    assert len(result.tool_calls) == 1

    tool_call = result.tool_calls[0]

    assert tool_call.call_id == "CALL-0001"
    assert tool_call.name == "get_validation_request"
    assert tool_call.arguments == {
        "request_id": "REQ-0001"
    }


def test_parses_final_assistant_text() -> None:
    raw_response = json.dumps(
        {
            "model": "synthetic-qwen-model",
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": "Operazione completata.",
                    },
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": 20,
                "completion_tokens": 5,
                "total_tokens": 25,
            },
        },
        separators=(",", ":"),
    ).encode("utf-8")

    result = _parse_tool_response(
        raw_response=raw_response,
        duration_ms=40,
    )

    assert result.content == "Operazione completata."
    assert result.tool_calls == ()
    assert result.finish_reason == "stop"


@pytest.mark.parametrize(
    "arguments",
    [
        "not json",
        "[]",
        "null",
                (
            '{"request_id":"REQ-0001",'
            '"request_id":"REQ-0002"}'
        ),
    ],
)
def test_rejects_invalid_tool_arguments(
    arguments: str,
) -> None:
    raw_response = json.dumps(
        {
            "model": "synthetic-qwen-model",
            "choices": [
                {
                    "message": {
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "CALL-0001",
                                "type": "function",
                                "function": {
                                    "name": (
                                        "get_validation_request"
                                    ),
                                    "arguments": arguments,
                                },
                            }
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "usage": {
                "prompt_tokens": 1,
                "completion_tokens": 1,
                "total_tokens": 2,
            },
        },
        separators=(",", ":"),
    ).encode("utf-8")

    with pytest.raises(
        ToolCallingProviderError
    ):
        _parse_tool_response(
            raw_response=raw_response,
            duration_ms=10,
        )

@pytest.mark.parametrize(
    "base_url",
    [
        "file:///tmp/model",
        "ftp://127.0.0.1:8000",
        "http://example.com:8000",
        "https://api.openai.com",
    ],
)
def test_rejects_non_local_tool_endpoint(
    base_url: str,
) -> None:
    configuration = QwenClientConfiguration(
        base_url=base_url,
        api_key="synthetic-test-key",
        model="synthetic-qwen-model",
    )

    with pytest.raises(ValueError):
        QwenToolCallingProvider(configuration)

def test_rejects_too_many_tool_calls() -> None:
    tool_calls = [
        {
            "id": f"CALL-{index}",
            "type": "function",
            "function": {
                "name": "get_validation_request",
                "arguments": (
                    '{"request_id":"REQ-0001"}'
                ),
            },
        }
        for index in range(
            MAX_TOOL_CALLS_PER_RESPONSE + 1
        )
    ]

    raw_response = json.dumps(
        {
            "model": "synthetic-qwen-model",
            "choices": [
                {
                    "message": {
                        "content": None,
                        "tool_calls": tool_calls,
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "usage": {
                "prompt_tokens": 1,
                "completion_tokens": 1,
                "total_tokens": 2,
            },
        },
        separators=(",", ":"),
    ).encode("utf-8")

    with pytest.raises(
        ToolCallingProviderError,
        match="too many",
    ):
        _parse_tool_response(
            raw_response=raw_response,
            duration_ms=10,
        )


def test_rejects_response_without_content_or_calls() -> None:
    raw_response = json.dumps(
        {
            "model": "synthetic-qwen-model",
            "choices": [
                {
                    "message": {
                        "content": None,
                    },
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": 1,
                "completion_tokens": 1,
                "total_tokens": 2,
            },
        },
        separators=(",", ":"),
    ).encode("utf-8")

    with pytest.raises(
        ToolCallingProviderError,
        match="neither content nor tool calls",
    ):
        _parse_tool_response(
            raw_response=raw_response,
            duration_ms=10,
        )


def test_rejects_duplicate_tool_definition() -> None:
    provider = QwenToolCallingProvider(
        create_configuration()
    )
    tool = create_tool()

    with pytest.raises(
        ValueError,
        match="Duplicate tool name",
    ):
        provider.complete_with_tools(
            messages=(
                ToolConversationMessage(
                    role="user",
                    content="Test",
                ),
            ),
            tools=(
                tool,
                tool,
            ),
        )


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


def test_rejected_response_without_usage_is_fatal() -> None:
    with pytest.raises(ToolCallingProviderError) as caught:
        _parse_tool_response(
            raw_response=raw_response(
                [("c1", READ_TOOL, "not json")], usage=False
            ),
            duration_ms=1,
        )

    assert not isinstance(caught.value, RecoverableToolCallError)
