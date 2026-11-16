"""Provider-independent contracts for model tool calling."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, runtime_checkable

from secure_ioc_agent.audit.models import JsonValue
from secure_ioc_agent.providers.models import ModelUsage


@dataclass(frozen=True, slots=True)
class ModelToolDefinition:
    """One tool schema exposed to a language model."""

    name: str
    description: str
    input_schema: dict[str, JsonValue]
    requires_confirmation: bool


@dataclass(frozen=True, slots=True)
class ModelToolCall:
    """One structured tool call requested by a model."""

    call_id: str
    name: str
    arguments: dict[str, JsonValue]


@dataclass(frozen=True, slots=True)
class ToolConversationMessage:
    """One message in a provider-independent tool conversation."""

    role: str
    content: str | None
    tool_calls: tuple[ModelToolCall, ...] = ()
    tool_call_id: str | None = None


@dataclass(frozen=True, slots=True)
class ToolCallingModelResponse:
    """Provider-independent response with text or tool calls."""

    provider: str
    model: str
    content: str | None
    tool_calls: tuple[ModelToolCall, ...]
    usage: ModelUsage
    duration_ms: int
    finish_reason: str | None


class ToolCallingProviderError(RuntimeError):
    """Raised when a provider returns invalid tool-calling data."""


class RecoverableToolCallReason(StrEnum):
    """Why a whole tool-call response was rejected but may be retried."""

    INVALID_TOOL_ARGUMENTS = "INVALID_TOOL_ARGUMENTS"
    TOO_MANY_TOOL_CALLS = "TOO_MANY_TOOL_CALLS"


class RecoverableToolCallError(ToolCallingProviderError):
    """Raised when a response is rejected as a whole and may be retried.

    No tool call of the rejected response is ever executed. The message
    and attributes never contain text produced by the model.
    """

    def __init__(
        self,
        message: str,
        reason: RecoverableToolCallReason,
        limit: int | None = None,
        usage: ModelUsage | None = None,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.limit = limit
        # Token usage of the rejected response, when the provider
        # reported it: the tokens were consumed even if no call ran.
        self.usage = usage


@runtime_checkable
class ToolCallingModelProvider(Protocol):
    """Replaceable provider interface supporting model tool calls."""

    def complete_with_tools(
        self,
        messages: tuple[
            ToolConversationMessage,
            ...,
        ],
        tools: tuple[ModelToolDefinition, ...],
    ) -> ToolCallingModelResponse:
        """Return assistant text or validated tool calls."""
        ...