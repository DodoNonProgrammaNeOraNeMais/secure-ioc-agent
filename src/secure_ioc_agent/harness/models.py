"""Provider-independent models for the bounded agent harness."""

from dataclasses import dataclass
from enum import StrEnum

from secure_ioc_agent.backend.decision_validation import (
    CustomerIndicatorDecision,
)


class HarnessStopReason(StrEnum):
    """Explicit reasons why one harness run stopped."""

    COMPLETED = "COMPLETED"
    MAX_ITERATIONS_REACHED = "MAX_ITERATIONS_REACHED"
    PROVIDER_ERROR = "PROVIDER_ERROR"
    INVALID_MODEL_OUTPUT = "INVALID_MODEL_OUTPUT"


@dataclass(frozen=True, slots=True)
class HarnessConfiguration:
    """Execution limits for one bounded harness run."""

    max_iterations: int = 3


@dataclass(frozen=True, slots=True)
class HarnessTokenUsage:
    """Accumulated token usage for one harness run."""

    input_tokens: int
    output_tokens: int
    total_tokens: int


@dataclass(frozen=True, slots=True)
class HarnessRunResult:
    """Immutable result of one bounded harness execution."""

    run_id: str
    completed: bool
    stop_reason: HarnessStopReason
    iterations: int
    decisions: tuple[CustomerIndicatorDecision, ...]
    token_usage: HarnessTokenUsage
    provider: str | None
    model: str | None
    last_error_type: str | None
    last_error_message: str | None