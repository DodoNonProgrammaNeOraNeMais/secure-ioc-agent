"""Tool-calling extension for the local OpenAI-compatible provider."""

import json
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request

from secure_ioc_agent.audit.models import JsonValue
from secure_ioc_agent.providers.models import (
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
    open_loopback_endpoint,
)
from secure_ioc_agent.providers.tool_models import (
    ModelToolCall,
    ModelToolDefinition,
    RecoverableToolCallError,
    RecoverableToolCallReason,
    ToolCallingModelResponse,
    ToolCallingProviderError,
    ToolConversationMessage,
)

MAX_TOOLS = 32
MAX_TOOL_CALLS_PER_RESPONSE = 8
MAX_TOOL_ARGUMENT_CHARACTERS = 65_536
MAX_TOOL_ARGUMENT_DEPTH = 32
MAX_TOOL_NAME_CHARACTERS = 64
# Output budget for one tool-calling response; the per-run token cap in
# ToolAgentConfiguration bounds the total cost of a run.
DEFAULT_TOOL_MAX_OUTPUT_TOKENS = 1024
MAX_CONVERSATION_MESSAGES = 128
MAX_CONVERSATION_CHARACTERS = 500_000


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
        messages: tuple[
            ToolConversationMessage,
            ...,
        ],
        tools: tuple[ModelToolDefinition, ...],
    ) -> ToolCallingModelResponse:
        """Request assistant text or validated tool calls."""
        validated_messages = _validate_messages(messages)
        validated_tools = _validate_tools(tools)

        request_body = {
            "model": self._configuration.model,
            "messages": [
                _message_to_openai_schema(message)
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
            allow_nan=False,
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
            with open_loopback_endpoint(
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
            if isinstance(exc.reason, TimeoutError):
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
    messages: tuple[
        ToolConversationMessage,
        ...,
    ],
) -> tuple[ToolConversationMessage, ...]:
    """Validate a complete tool-aware conversation."""
    if not messages:
        raise ValueError(
            "At least one model message is required"
        )

    if len(messages) > MAX_CONVERSATION_MESSAGES:
        raise ValueError(
            "Tool conversation contains too many messages"
        )

    total_characters = 0
    known_tool_call_ids: set[str] = set()
    answered_tool_call_ids: set[str] = set()

    for message in messages:
        if message.content is not None:
            total_characters += len(message.content)

        if message.role in {"system", "user"}:
            _validate_plain_message(message)
            continue

        if message.role == "assistant":
            _validate_assistant_message(
                message=message,
                known_tool_call_ids=known_tool_call_ids,
            )
            continue

        if message.role == "tool":
            _validate_tool_result_message(
                message=message,
                known_tool_call_ids=known_tool_call_ids,
                answered_tool_call_ids=(
                    answered_tool_call_ids
                ),
            )
            continue

        raise ValueError(
            "Unsupported tool-conversation message role"
        )

    if total_characters > MAX_CONVERSATION_CHARACTERS:
        raise ValueError(
            "Tool conversation exceeds the maximum size"
        )

    missing_results = (
        known_tool_call_ids
        - answered_tool_call_ids
    )

    if missing_results:
        raise ValueError(
            "Tool conversation contains unanswered tool calls"
        )

    return messages


def _validate_plain_message(
    message: ToolConversationMessage,
) -> None:
    """Validate one system or user message."""
    if not message.content:
        raise ValueError(
            "System and user messages require content"
        )

    if message.tool_calls:
        raise ValueError(
            "System and user messages cannot contain tool calls"
        )

    if message.tool_call_id is not None:
        raise ValueError(
            "System and user messages cannot reference a tool call"
        )


def _validate_assistant_message(
    message: ToolConversationMessage,
    known_tool_call_ids: set[str],
) -> None:
    """Validate one assistant message."""
    if message.tool_call_id is not None:
        raise ValueError(
            "Assistant messages cannot reference a tool call"
        )

    if not message.content and not message.tool_calls:
        raise ValueError(
            "Assistant message requires content or tool calls"
        )

    for tool_call in message.tool_calls:
        _validate_model_tool_call(tool_call)

        if tool_call.call_id in known_tool_call_ids:
            raise ValueError(
                f"Duplicate tool call ID: {tool_call.call_id}"
            )

        known_tool_call_ids.add(tool_call.call_id)


def _validate_tool_result_message(
    message: ToolConversationMessage,
    known_tool_call_ids: set[str],
    answered_tool_call_ids: set[str],
) -> None:
    """Validate one tool-result message."""
    if not message.content:
        raise ValueError(
            "Tool result message requires content"
        )

    if message.tool_calls:
        raise ValueError(
            "Tool result message cannot request tool calls"
        )

    if not message.tool_call_id:
        raise ValueError(
            "Tool result message requires tool_call_id"
        )

    if message.tool_call_id not in known_tool_call_ids:
        raise ValueError(
            "Tool result references an unknown tool call"
        )

    if message.tool_call_id in answered_tool_call_ids:
        raise ValueError(
            "Tool call already has a result"
        )

    answered_tool_call_ids.add(message.tool_call_id)


def _validate_model_tool_call(
    tool_call: ModelToolCall,
) -> None:
    """Validate one assistant-requested tool call."""
    if (
        not tool_call.call_id
        or tool_call.call_id
        != tool_call.call_id.strip()
    ):
        raise ValueError(
            "Tool call ID must be canonical non-blank text"
        )

    if (
        not tool_call.name
        or tool_call.name != tool_call.name.strip()
    ):
        raise ValueError(
            "Tool call name must be canonical non-blank text"
        )


def _message_to_openai_schema(
    message: ToolConversationMessage,
) -> dict[str, JsonValue]:
    """Convert one tool-aware message to OpenAI format."""
    if message.role in {"system", "user"}:
        return {
            "role": message.role,
            "content": message.content,
        }

    if message.role == "assistant":
        serialized_message: dict[str, JsonValue] = {
            "role": "assistant",
            "content": message.content,
        }

        if message.tool_calls:
            serialized_message["tool_calls"] = [
                {
                    "id": tool_call.call_id,
                    "type": "function",
                    "function": {
                        "name": tool_call.name,
                        "arguments": json.dumps(
                            tool_call.arguments,
                            ensure_ascii=False,
                            sort_keys=True,
                            separators=(",", ":"),
                        ),
                    },
                }
                for tool_call in message.tool_calls
            ]

        return serialized_message

    if message.role == "tool":
        if message.tool_call_id is None:
            raise ValueError(
                "Tool result message requires tool_call_id"
            )

        return {
            "role": "tool",
            "tool_call_id": message.tool_call_id,
            "content": message.content,
        }

    raise ValueError(
        "Unsupported tool-conversation message role"
    )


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
        if (
            not tool.name
            or tool.name != tool.name.strip()
        ):
            raise ValueError(
                "Tool name must be canonical non-blank text"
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

    # Usage is mandatory and read before the tool calls: a missing or
    # invalid usage is fatal for every response, and a rejected but
    # recoverable response still accounts for the tokens it consumed.
    parsed_usage = _parse_usage(usage)

    raw_tool_calls = message.get("tool_calls", [])

    try:
        tool_calls = _parse_tool_calls(raw_tool_calls)
    except RecoverableToolCallError as exc:
        exc.usage = parsed_usage
        raise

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
    """Parse and validate all requested tool calls.

    Validation is all-or-nothing and runs in two passes. The first pass
    checks the structure of every call and is always fatal, so that a
    structural defect (for example a duplicate ID) is never downgraded
    to a recoverable error by a malformed argument elsewhere. The second
    pass checks the call count and parses the arguments: these failures
    reject the whole response with a recoverable error.
    """
    if not isinstance(raw_tool_calls, list):
        raise ToolCallingProviderError(
            "tool_calls must be an array"
        )

    structural_calls = _validate_tool_call_structure(
        raw_tool_calls
    )

    if len(structural_calls) > MAX_TOOL_CALLS_PER_RESPONSE:
        raise RecoverableToolCallError(
            "Model requested too many tool calls",
            reason=(
                RecoverableToolCallReason
                .TOO_MANY_TOOL_CALLS
            ),
            limit=MAX_TOOL_CALLS_PER_RESPONSE,
        )

    return tuple(
        ModelToolCall(
            call_id=call_id,
            name=name,
            arguments=_parse_arguments(raw_arguments),
        )
        for call_id, name, raw_arguments in structural_calls
    )


def _validate_tool_call_structure(
    raw_tool_calls: list[object],
) -> list[tuple[str, str, str]]:
    """Return (ID, name, raw arguments) after structural checks."""
    structural_calls: list[tuple[str, str, str]] = []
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
                "Duplicate tool call ID in one response"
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

        if len(name) > MAX_TOOL_NAME_CHARACTERS:
            raise ToolCallingProviderError(
                "Tool function name exceeds the maximum length"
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

        structural_calls.append(
            (call_id, name, raw_arguments)
        )
        call_ids.add(call_id)

    return structural_calls


def _invalid_arguments_error(
    message: str,
) -> RecoverableToolCallError:
    """Build one recoverable argument error without model text."""
    return RecoverableToolCallError(
        message,
        reason=(
            RecoverableToolCallReason
            .INVALID_TOOL_ARGUMENTS
        ),
    )


def _parse_arguments(
    raw_arguments: str,
) -> dict[str, JsonValue]:
    """Parse one strict JSON object containing tool arguments."""
    try:
        arguments = json.loads(
            raw_arguments,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_standard_constant,
        )
    except (json.JSONDecodeError, RecursionError) as exc:
        raise _invalid_arguments_error(
            "Tool arguments contain invalid JSON"
        ) from exc

    if not isinstance(arguments, dict):
        raise _invalid_arguments_error(
            "Tool arguments must be a JSON object"
        )

    return {
        str(key): _normalize_json_value(value, depth=1)
        for key, value in arguments.items()
    }


def _reject_non_standard_constant(
    constant: str,
) -> object:
    """Reject NaN, Infinity and -Infinity, which are not JSON."""
    del constant
    raise _invalid_arguments_error(
        "Tool arguments contain a non-standard numeric constant"
    )


def _reject_duplicate_keys(
    pairs: list[tuple[str, object]],
) -> dict[str, object]:
    """Reject duplicate keys in model-generated JSON."""
    result: dict[str, object] = {}

    for key, value in pairs:
        if key in result:
            raise _invalid_arguments_error(
                "Tool arguments contain a duplicate field"
            )

        result[key] = value

    return result


def _normalize_json_value(
    value: object,
    depth: int,
) -> JsonValue:
    """Normalize one parsed JSON-compatible value with bounded depth.

    The explicit depth limit rejects deeply nested arguments before the
    interpreter recursion limit is reached.
    """
    if depth > MAX_TOOL_ARGUMENT_DEPTH:
        raise _invalid_arguments_error(
            "Tool arguments exceed the maximum nesting depth"
        )

    if value is None:
        return None

    if isinstance(value, bool | int | float | str):
        return value

    if isinstance(value, list):
        return [
            _normalize_json_value(item, depth=depth + 1)
            for item in value
        ]

    if isinstance(value, dict):
        normalized: dict[str, JsonValue] = {}

        for key, nested_value in value.items():
            if not isinstance(key, str):
                raise ToolCallingProviderError(
                    "Tool argument keys must be strings"
                )

            normalized[key] = _normalize_json_value(
                nested_value,
                depth=depth + 1,
            )

        return normalized

    raise ToolCallingProviderError(
        "Tool arguments contain a non-JSON value"
    )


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