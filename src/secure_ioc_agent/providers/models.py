"""Provider-independent language-model contracts."""

from dataclasses import dataclass
from typing import Protocol, runtime_checkable


@dataclass(frozen=True, slots=True)
class ModelMessage:
    """One provider-independent chat message."""

    role: str
    content: str


@dataclass(frozen=True, slots=True)
class ModelUsage:
    """Token usage reported by a model provider."""

    input_tokens: int
    output_tokens: int
    total_tokens: int


@dataclass(frozen=True, slots=True)
class ModelResponse:
    """Provider-independent language-model response."""

    provider: str
    model: str
    content: str
    usage: ModelUsage
    duration_ms: int
    finish_reason: str | None


class ModelProviderError(RuntimeError):
    """Raised when a model provider cannot return a valid response."""


class ModelProviderTimeoutError(ModelProviderError):
    """Raised when a model request exceeds its configured timeout."""


class ModelProviderConnectionError(ModelProviderError):
    """Raised when the local model endpoint cannot be reached."""


class ModelProviderResponseError(ModelProviderError):
    """Raised when a model provider returns an invalid response."""


@runtime_checkable
class ModelProvider(Protocol):
    """Replaceable interface implemented by language-model providers."""

    def complete(
        self,
        messages: tuple[ModelMessage, ...],
    ) -> ModelResponse:
        """Return one validated response for the supplied messages."""
        ...