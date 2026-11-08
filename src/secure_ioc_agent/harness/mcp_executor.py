"""Synchronous ToolExecutor adapter for an in-process MCP server."""

import json
import time
from collections.abc import Mapping, Sequence

import anyio
from mcp import Client
from mcp.server import MCPServer
from mcp.types import TextContent

from secure_ioc_agent.audit.models import JsonValue
from secure_ioc_agent.harness.tool_dispatcher import (
    MAX_TOOL_RESULT_CHARACTERS,
    ToolExecutionResult,
)


class McpToolExecutorError(RuntimeError):
    """Raised when an MCP result cannot be normalized safely."""


class InProcessMcpToolExecutor:
    """Execute tools against one in-process MCP server."""

    def __init__(
        self,
        server: MCPServer[None],
    ) -> None:
        self._server = server

    def execute(
        self,
        tool_name: str,
        arguments: dict[str, JsonValue],
    ) -> ToolExecutionResult:
        """Execute one MCP tool through the official client."""
        validated_tool_name = _validate_tool_name(
            tool_name
        )
        validated_arguments = _validate_arguments(
            arguments
        )

        return anyio.run(
            self._execute_async,
            validated_tool_name,
            validated_arguments,
        )

    async def _execute_async(
        self,
        tool_name: str,
        arguments: dict[str, JsonValue],
    ) -> ToolExecutionResult:
        """Run one MCP call and normalize its result."""
        started_at = time.perf_counter()

        async with Client(self._server) as client:
            result = await client.call_tool(
                tool_name,
                arguments,
            )

        duration_ms = round(
            (time.perf_counter() - started_at) * 1000
        )

        structured_content = _normalize_structured_content(
            result.structured_content
        )
        text_content = _extract_text_content(
            result.content
        )

        if structured_content is not None:
            canonical_content = json.dumps(
                structured_content,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
        elif text_content:
            canonical_content = text_content
        else:
            raise McpToolExecutorError(
                "MCP tool returned no supported content"
            )

        if len(canonical_content) > MAX_TOOL_RESULT_CHARACTERS:
            raise McpToolExecutorError(
                "MCP tool result exceeds the maximum allowed size"
            )

        is_error = result.is_error is True

        return ToolExecutionResult(
            success=not is_error,
            content=canonical_content,
            structured_content=structured_content,
            duration_ms=duration_ms,
            error_type=(
                "McpToolError"
                if is_error
                else None
            ),
        )


def _validate_tool_name(
    raw_value: str,
) -> str:
    """Validate one canonical MCP tool name."""
    if not raw_value or raw_value != raw_value.strip():
        raise ValueError(
            "MCP tool name must be non-blank "
            "without surrounding whitespace"
        )

    if len(raw_value) > 200:
        raise ValueError(
            "MCP tool name exceeds the maximum length"
        )

    return raw_value


def _validate_arguments(
    arguments: dict[str, JsonValue],
) -> dict[str, JsonValue]:
    """Return a detached JSON-compatible argument object."""
    normalized = _normalize_json_value(arguments)

    if not isinstance(normalized, dict):
        raise TypeError(
            "MCP tool arguments must be an object"
        )

    return normalized

def _normalize_structured_content(
    raw_value: object,
) -> dict[str, JsonValue] | None:
    """Normalize optional MCP structured content."""
    if raw_value is None:
        return None

    normalized = _normalize_json_value(raw_value)

    if not isinstance(normalized, dict):
        raise McpToolExecutorError(
            "MCP structured content must be an object"
        )

    return normalized


def _extract_text_content(
    raw_content: Sequence[object],
) -> str:
    """Extract bounded textual MCP content."""
    text_parts: list[str] = []

    for content_item in raw_content:
        if not isinstance(content_item, TextContent):
            raise McpToolExecutorError(
                "MCP tool returned unsupported non-text content"
            )

        if content_item.text:
            text_parts.append(content_item.text)

    return "\n".join(text_parts)


def _normalize_json_value(
    raw_value: object,
) -> JsonValue:
    """Recursively validate and detach one JSON-compatible value."""
    if raw_value is None:
        return None

    if isinstance(raw_value, bool | int | float | str):
        return raw_value

    if isinstance(raw_value, Mapping):
        normalized_object: dict[str, JsonValue] = {}

        for raw_key, nested_value in raw_value.items():
            if not isinstance(raw_key, str):
                raise McpToolExecutorError(
                    "MCP JSON object keys must be strings"
                )

            normalized_object[raw_key] = (
                _normalize_json_value(
                    nested_value
                )
            )

        return normalized_object

    if (
        isinstance(raw_value, Sequence)
        and not isinstance(
            raw_value,
            str | bytes | bytearray,
        )
    ):
        return [
            _normalize_json_value(item)
            for item in raw_value
        ]

    raise McpToolExecutorError(
        "MCP result contains a non-JSON value"
    )