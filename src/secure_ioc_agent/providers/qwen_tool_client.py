"""Tool-calling extension for the local OpenAI-compatible provider."""

import json
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from secure_ioc_agent.audit.models import JsonValue
from secure_ioc_agent.providers.models import (
    ModelMessage,
    ModelProviderConnectionError,
    ModelProviderResponseError,
    ModelProviderTimeoutError,
    ModelUsage,
)
from secure_ioc_agent.providers.qwen_client import (
    MAX_RESPONSE_BYTES,
    PROVIDER_NAME,
    QwenClientConfiguration,
    _chat_completions_url,
    _validate_configuration,
)
from secure_ioc_agent.providers.tool_models import (
    ModelToolCall,
    ModelToolDefinition,
    ToolCallingModelResponse,
    ToolCallingProviderError,
)

MAX_TOOLS = 32
MAX_TOOL_CALLS_PER_RESPONSE = 8
MAX_TOOL_ARGUMENT_CHARACTERS = 65_536


class QwenToolCallingProvider:
    """OpenAI-compatible provider supporting strict tool calls."""

    def __init__(
        self,
        configuration: QwenClientConfiguration,
    ) -> None:
        self._configuration = _validate_configuration(
            configuration
        )

    def complete_with_tools(
        self,
        messages: tuple[ModelMessage, ...],
        tools: tuple[ModelToolDefinition, ...],
    ) -> ToolCallingModelResponse:
        """Request assistant text or validated tool calls."""
        validated_messages = _validate_messages(messages)
        validated_tools = _validate_tools(tools)

        request_body = {
            "model": self._configuration.model,
            "messages": [
                {
                    "role": message.role,
                    "content": message.content,
                }
                for message in validated_messages
            ],
            "tools": [
                _tool_to_openai_schema(tool)
                for tool in validated_tools
            ],
            "tool_choice": "auto",
            "temperature": self._configuration.temperature,
            "max_tokens": (
                self._configuration.max_output_tokens
            ),
            "stream": False,
        }

        encoded_body = json.dumps(
            request_body,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")

        request = Request(
            url=_chat_completions_url(
                self._configuration.base_url
            ),
            data=encoded_body,
            method="POST",
            headers={
                "Authorization": (
                    f"Bearer {self._configuration.api_key}"
                ),
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )

        started_at = time.perf_counter()

        try:
            with urlopen(  # nosec B310
                request,
                timeout=self._configuration.timeout_seconds,
            ) as response:
                raw_response = response.read(
                    MAX_RESPONSE_BYTES + 1
                )
        except HTTPError as exc:
            raise ModelProviderResponseError(
                f"Model endpoint returned HTTP {exc.code}"
            ) from exc
        except TimeoutError as exc:
            raise ModelProviderTimeoutError(
                "Model request exceeded its timeout"
            ) from exc
        except URLError as exc:
            if isinstance(
                exc.reason,
                TimeoutError,
            ):
                raise ModelProviderTimeoutError(
                    "Model request exceeded its timeout"
                ) from exc

            raise ModelProviderConnectionError(
                "Local model endpoint is unavailable"
            ) from exc
        except OSError as exc:
            raise ModelProviderConnectionError(
                "Local model endpoint is unavailable"
            ) from exc

        duration_ms = round(
            (time.perf_counter() - started_at) * 1000
        )

        if len(raw_response) > MAX_RESPONSE_BYTES:
            raise ModelProviderResponseError(
                "Model response exceeds the maximum allowed size"
            )

        return _parse_tool_response(
            raw_response=raw_response,
            duration_ms=duration_ms,
        )


def _validate_messages(
    messages: tuple[ModelMessage, ...],
) -> tuple[ModelMessage, ...]:
    """Validate the conversation supplied to the model."""
    if not messages:
        raise ValueError(
            "At least one model message is required"
        )

    for message in messages:
        if message.role not in {
            "system",
            "user",
            "assistant",
            "tool",
        }:
            raise ValueError(
                "Unsupported model message role"
            )

        if not message.content:
            raise ValueError(
                "Model message content cannot be empty"
            )

    return messages


def _validate_tools(
    tools: tuple[ModelToolDefinition, ...],
) -> tuple[ModelToolDefinition, ...]:
    """Validate the bounded tool inventory."""
    if not tools:
        raise ValueError(
            "At least one tool definition is required"
        )

    if len(tools) > MAX_TOOLS:
        raise ValueError(
            "Too many tool definitions"
        )

    tool_names: set[str] = set()

    for tool in tools:
        if not tool.name:
            raise ValueError(
                "Tool name cannot be blank"
            )

        if tool.name != tool.name.strip():
            raise ValueError(
                "Tool name must not contain surrounding whitespace"
            )

        if tool.name in tool_names:
            raise ValueError(
                f"Duplicate tool name: {tool.name}"
            )

        if not tool.description:
            raise ValueError(
                "Tool description cannot be empty"
            )

        if tool.input_schema.get("type") != "object":
            raise ValueError(
                "Tool input schema must describe an object"
            )

        tool_names.add(tool.name)

    return tools


def _tool_to_openai_schema(
    tool: ModelToolDefinition,
) -> dict[str, JsonValue]:
    """Convert one provider-independent tool schema."""
    return {
        "type": "function",
        "function": {
            "name": tool.name,
            "description": tool.description,
            "parameters": tool.input_schema,
        },
    }


def _parse_tool_response(
    raw_response: bytes,
    duration_ms: int,
) -> ToolCallingModelResponse:
    """Parse one strict OpenAI-compatible tool response."""
    try:
        payload = json.loads(
            raw_response.decode("utf-8")
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ToolCallingProviderError(
            "Model endpoint returned invalid JSON"
        ) from exc

    if not isinstance(payload, dict):
        raise ToolCallingProviderError(
            "Model response must be an object"
        )

    model = payload.get("model")
    choices = payload.get("choices")
    usage = payload.get("usage")

    if not isinstance(model, str) or not model:
        raise ToolCallingProviderError(
            "Model response has no valid model ID"
        )

    if not isinstance(choices, list) or len(choices) != 1:
        raise ToolCallingProviderError(
            "Model response must contain one choice"
        )

    choice = choices[0]

    if not isinstance(choice, dict):
        raise ToolCallingProviderError(
            "Model choice must be an object"
        )

    message = choice.get("message")

    if not isinstance(message, dict):
        raise ToolCallingProviderError(
            "Model choice has no message"
        )

    content = message.get("content")

    if content is not None and not isinstance(content, str):
        raise ToolCallingProviderError(
            "Assistant content must be text or null"
        )

    raw_tool_calls = message.get(
        "tool_calls",
        [],
    )

    tool_calls = _parse_tool_calls(raw_tool_calls)

    if not tool_calls and not content:
        raise ToolCallingProviderError(
            "Model response contains neither content nor tool calls"
        )

    finish_reason = choice.get("finish_reason")

    if (
        finish_reason is not None
        and not isinstance(finish_reason, str)
    ):
        raise ToolCallingProviderError(
            "Finish reason must be text or null"
        )

    parsed_usage = _parse_usage(usage)

    return ToolCallingModelResponse(
        provider=PROVIDER_NAME,
        model=model,
        content=content,
        tool_calls=tool_calls,
        usage=parsed_usage,
        duration_ms=duration_ms,
        finish_reason=finish_reason,
    )


def _parse_tool_calls(
    raw_tool_calls: object,
) -> tuple[ModelToolCall, ...]:
    """Parse and validate all requested tool calls."""
    if not isinstance(raw_tool_calls, list):
        raise ToolCallingProviderError(
            "tool_calls must be an array"
        )

    if len(raw_tool_calls) > MAX_TOOL_CALLS_PER_RESPONSE:
        raise ToolCallingProviderError(
            "Model requested too many tool calls"
        )

    parsed_calls: list[ModelToolCall] = []
    call_ids: set[str] = set()

    for raw_call in raw_tool_calls:
        if not isinstance(raw_call, dict):
            raise ToolCallingProviderError(
                "Tool call must be an object"
            )

        call_id = raw_call.get("id")
        call_type = raw_call.get("type")
        function = raw_call.get("function")

        if not isinstance(call_id, str) or not call_id:
            raise ToolCallingProviderError(
                "Tool call ID is invalid"
            )

        if call_id in call_ids:
            raise ToolCallingProviderError(
                f"Duplicate tool call ID: {call_id}"
            )

        if call_type != "function":
            raise ToolCallingProviderError(
                "Only function tool calls are supported"
            )

        if not isinstance(function, dict):
            raise ToolCallingProviderError(
                "Tool function must be an object"
            )

        name = function.get("name")
        raw_arguments = function.get("arguments")

        if not isinstance(name, str) or not name:
            raise ToolCallingProviderError(
                "Tool function name is invalid"
            )

        if not isinstance(raw_arguments, str):
            raise ToolCallingProviderError(
                "Tool arguments must be encoded as JSON text"
            )

        if (
            len(raw_arguments)
            > MAX_TOOL_ARGUMENT_CHARACTERS
        ):
            raise ToolCallingProviderError(
                "Tool arguments exceed the maximum size"
            )

        arguments = _parse_arguments(
            raw_arguments
        )

        parsed_calls.append(
            ModelToolCall(
                call_id=call_id,
                name=name,
                arguments=arguments,
            )
        )
        call_ids.add(call_id)

    return tuple(parsed_calls)


def _parse_arguments(
    raw_arguments: str,
) -> dict[str, JsonValue]:
    """Parse one strict JSON object containing tool arguments."""
    try:
        arguments = json.loads(
            raw_arguments,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except json.JSONDecodeError as exc:
        raise ToolCallingProviderError(
            "Tool arguments contain invalid JSON"
        ) from exc

    if not isinstance(arguments, dict):
        raise ToolCallingProviderError(
            "Tool arguments must be a JSON object"
        )

    return arguments


def _reject_duplicate_keys(
    pairs: list[tuple[str, object]],
) -> dict[str, object]:
    """Reject duplicate keys in model-generated JSON."""
    result: dict[str, object] = {}

    for key, value in pairs:
        if key in result:
            raise ToolCallingProviderError(
                f"Duplicate tool argument field: {key}"
            )

        result[key] = value

    return result


def _parse_usage(
    raw_usage: object,
) -> ModelUsage:
    """Parse mandatory token usage."""
    if not isinstance(raw_usage, dict):
        raise ToolCallingProviderError(
            "Model response has no valid token usage"
        )

    input_tokens = raw_usage.get("prompt_tokens")
    output_tokens = raw_usage.get("completion_tokens")
    total_tokens = raw_usage.get("total_tokens")

    if (
        not isinstance(input_tokens, int)
        or isinstance(input_tokens, bool)
        or input_tokens < 0
    ):
        raise ToolCallingProviderError(
            "Input token usage is invalid"
        )

    if (
        not isinstance(output_tokens, int)
        or isinstance(output_tokens, bool)
        or output_tokens < 0
    ):
        raise ToolCallingProviderError(
            "Output token usage is invalid"
        )

    if (
        not isinstance(total_tokens, int)
        or isinstance(total_tokens, bool)
        or total_tokens < 0
    ):
        raise ToolCallingProviderError(
            "Total token usage is invalid"
        )

    if total_tokens != input_tokens + output_tokens:
        raise ToolCallingProviderError(
            "Token usage is inconsistent"
        )

    return ModelUsage(
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        total_tokens=total_tokens,
    )