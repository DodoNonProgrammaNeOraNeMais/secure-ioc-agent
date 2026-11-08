"""Bounded provider loop for generating candidate IOC decisions."""

from dataclasses import dataclass

from secure_ioc_agent.audit.jsonl_logger import (
    JsonlAuditLogger,
)
from secure_ioc_agent.audit.models import (
    AuditEvent,
    AuditEventType,
)
from secure_ioc_agent.harness.models import (
    HarnessConfiguration,
    HarnessRunResult,
    HarnessStopReason,
    HarnessTokenUsage,
)
from secure_ioc_agent.providers.decision_parser import (
    DecisionOutputParseError,
)
from secure_ioc_agent.providers.decision_proposal import (
    DecisionProposalRequest,
    propose_candidate_decisions,
)
from secure_ioc_agent.providers.models import (
    ModelProvider,
    ModelProviderError,
)


@dataclass(slots=True)
class _MutableTokenUsage:
    """Internal mutable token accumulator."""

    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0

    def to_immutable(
        self,
    ) -> HarnessTokenUsage:
        """Return an immutable token-usage snapshot."""
        return HarnessTokenUsage(
            input_tokens=self.input_tokens,
            output_tokens=self.output_tokens,
            total_tokens=self.total_tokens,
        )


class DecisionAgentHarness:
    """Run bounded model attempts for candidate IOC decisions."""

    def __init__(
        self,
        provider: ModelProvider,
        audit_logger: JsonlAuditLogger,
        configuration: HarnessConfiguration | None = None,
    ) -> None:
        self._provider = provider
        self._audit_logger = audit_logger
        self._configuration = _validate_configuration(
            configuration or HarnessConfiguration()
        )

    def run(
        self,
        run_id: str,
        request: DecisionProposalRequest,
    ) -> HarnessRunResult:
        """Run until valid output or an explicit stop condition."""
        validated_run_id = _validate_run_id(run_id)
        token_usage = _MutableTokenUsage()

        self._audit_logger.write(
            AuditEvent(
                run_id=validated_run_id,
                step=0,
                event_type=AuditEventType.RUN_STARTED,
                success=True,
                details={
                    "request_id": request.request_id,
                    "message_id": request.message_id,
                    "max_iterations": (
                        self._configuration.max_iterations
                    ),
                },
            )
        )

        last_error_type: str | None = None
        last_error_message: str | None = None

        for iteration in range(
            1,
            self._configuration.max_iterations + 1,
        ):
            self._audit_logger.write(
                AuditEvent(
                    run_id=validated_run_id,
                    step=iteration,
                    event_type=AuditEventType.MODEL_REQUEST,
                    details={
                        "request_id": request.request_id,
                        "message_id": request.message_id,
                        "attempt": iteration,
                    },
                )
            )

            try:
                proposal = propose_candidate_decisions(
                    provider=self._provider,
                    request=request,
                )
            except ModelProviderError as exc:
                last_error_type = type(exc).__name__
                last_error_message = str(exc)

                self._write_model_error(
                    run_id=validated_run_id,
                    step=iteration,
                    error=exc,
                    retry_allowed=(
                        iteration
                        < self._configuration.max_iterations
                    ),
                )

                continue
            except DecisionOutputParseError as exc:
                last_error_type = type(exc).__name__
                last_error_message = str(exc)

                self._write_model_error(
                    run_id=validated_run_id,
                    step=iteration,
                    error=exc,
                    retry_allowed=(
                        iteration
                        < self._configuration.max_iterations
                    ),
                )

                continue

            token_usage.input_tokens += (
                proposal.usage.input_tokens
            )
            token_usage.output_tokens += (
                proposal.usage.output_tokens
            )
            token_usage.total_tokens += (
                proposal.usage.total_tokens
            )

            self._audit_logger.write(
                AuditEvent(
                    run_id=validated_run_id,
                    step=iteration,
                    event_type=AuditEventType.MODEL_RESPONSE,
                    success=True,
                    duration_ms=proposal.duration_ms,
                    provider=proposal.provider,
                    model=proposal.model,
                    input_tokens=proposal.usage.input_tokens,
                    output_tokens=proposal.usage.output_tokens,
                    total_tokens=proposal.usage.total_tokens,
                    details={
                        "finish_reason": (
                            proposal.finish_reason
                        ),
                        "decision_count": len(
                            proposal.decisions
                        ),
                    },
                )
            )

            self._audit_logger.write(
                AuditEvent(
                    run_id=validated_run_id,
                    step=iteration,
                    event_type=AuditEventType.STOP_CONDITION,
                    success=True,
                    details={
                        "reason": (
                            HarnessStopReason.COMPLETED.value
                        ),
                    },
                )
            )

            self._audit_logger.write(
                AuditEvent(
                    run_id=validated_run_id,
                    step=iteration,
                    event_type=AuditEventType.RUN_COMPLETED,
                    success=True,
                    provider=proposal.provider,
                    model=proposal.model,
                    input_tokens=token_usage.input_tokens,
                    output_tokens=token_usage.output_tokens,
                    total_tokens=token_usage.total_tokens,
                    details={
                        "iterations": iteration,
                        "decision_count": len(
                            proposal.decisions
                        ),
                    },
                )
            )

            return HarnessRunResult(
                run_id=validated_run_id,
                completed=True,
                stop_reason=HarnessStopReason.COMPLETED,
                iterations=iteration,
                decisions=proposal.decisions,
                token_usage=token_usage.to_immutable(),
                provider=proposal.provider,
                model=proposal.model,
                last_error_type=None,
                last_error_message=None,
            )

        stop_reason = _stop_reason_for_error(
            last_error_type
        )

        self._audit_logger.write(
            AuditEvent(
                run_id=validated_run_id,
                step=self._configuration.max_iterations,
                event_type=AuditEventType.STOP_CONDITION,
                success=False,
                error_type=last_error_type,
                details={
                    "reason": stop_reason.value,
                    "iterations": (
                        self._configuration.max_iterations
                    ),
                },
            )
        )

        self._audit_logger.write(
            AuditEvent(
                run_id=validated_run_id,
                step=self._configuration.max_iterations,
                event_type=AuditEventType.RUN_FAILED,
                success=False,
                error_type=last_error_type,
                details={
                    "reason": stop_reason.value,
                    "error_message": (
                        last_error_message or
                        "Unknown harness failure"
                    ),
                },
            )
        )

        return HarnessRunResult(
            run_id=validated_run_id,
            completed=False,
            stop_reason=stop_reason,
            iterations=self._configuration.max_iterations,
            decisions=(),
            token_usage=token_usage.to_immutable(),
            provider=None,
            model=None,
            last_error_type=last_error_type,
            last_error_message=last_error_message,
        )

    def _write_model_error(
        self,
        run_id: str,
        step: int,
        error: Exception,
        retry_allowed: bool,
    ) -> None:
        """Record one provider or parser failure."""
        self._audit_logger.write(
            AuditEvent(
                run_id=run_id,
                step=step,
                event_type=AuditEventType.MODEL_ERROR,
                success=False,
                error_type=type(error).__name__,
                details={
                    "error_message": str(error),
                    "retry_allowed": retry_allowed,
                },
            )
        )


def _validate_configuration(
    configuration: HarnessConfiguration,
) -> HarnessConfiguration:
    """Validate bounded harness execution limits."""
    if (
        not isinstance(configuration.max_iterations, int)
        or isinstance(configuration.max_iterations, bool)
        or not 1 <= configuration.max_iterations <= 8
    ):
        raise ValueError(
            "Maximum iterations must be between 1 and 8"
        )

    return configuration


def _validate_run_id(
    raw_value: str,
) -> str:
    """Validate one canonical run identifier."""
    if not raw_value or raw_value != raw_value.strip():
        raise ValueError(
            "Run ID must be non-blank without "
            "surrounding whitespace"
        )

    if len(raw_value) > 100:
        raise ValueError(
            "Run ID exceeds the maximum length"
        )

    return raw_value


def _stop_reason_for_error(
    last_error_type: str | None,
) -> HarnessStopReason:
    """Return the explicit stop reason for the final error."""
    if last_error_type == "DecisionOutputParseError":
        return HarnessStopReason.INVALID_MODEL_OUTPUT

    if last_error_type is not None:
        return HarnessStopReason.PROVIDER_ERROR

    return HarnessStopReason.MAX_ITERATIONS_REACHED