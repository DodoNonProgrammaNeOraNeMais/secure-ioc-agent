"""Provider-independent contracts for model tool calling."""

from dataclasses import dataclass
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