"""Bounded audited agent loop with controlled MCP tool dispatch."""

import json
from dataclasses import dataclass, field
from enum import StrEnum

from secure_ioc_agent.audit.jsonl_logger import (
    AuditLoggingError,
    JsonlAuditLogger,
)
from secure_ioc_agent.audit.models import (
    AuditEvent,
    AuditEventType,
)
from secure_ioc_agent.harness.tool_dispatcher import (
    ToolDispatcher,
    ToolDispatchResult,
)
from secure_ioc_agent.providers.models import (
    ModelProviderError,
    ModelUsage,
)
from secure_ioc_agent.providers.tool_models import (
    RecoverableToolCallError,
    RecoverableToolCallReason,
    ToolCallingModelProvider,
    ToolCallingProviderError,
    ToolConversationMessage,
)

# Maximum number of rejected-but-recoverable model responses per run.
# Each retry also consumes one iteration of the bounded loop.
MAX_RECOVERABLE_RETRIES = 2

_INVALID_ARGUMENTS_CORRECTION = (
    "La risposta precedente conteneva argomenti non validi per una "
    "chiamata a tool: nessuna azione è stata eseguita. Ripeti la "
    "chiamata con argomenti JSON validi."
)
_TOO_MANY_CALLS_CORRECTION = (
    "La risposta precedente richiedeva troppe chiamate a tool: "
    "nessuna azione è stata eseguita. Nella prossima risposta puoi "
    "richiedere al massimo {limit} chiamate a tool."
)
_TOOL_BUDGET_EXHAUSTED_CORRECTION = (
    "La risposta precedente richiedeva chiamate a tool, ma il limite "
    "di chiamate per questa esecuzione è esaurito: nessuna azione è "
    "stata eseguita. Rispondi senza chiamare tool."
)
# Fixed assistant turn written by the harness in place of a rejected
# response. It keeps user/assistant alternation valid for chat
# templates that reject two consecutive "user" messages (for example
# Mistral models served by llama.cpp) and never contains model output.
_REJECTED_RESPONSE_PLACEHOLDER = (
    "Risposta non valida: nessuna azione eseguita."
)


class ToolAgentStopReason(StrEnum):
    """Explicit stop reason for one tool-aware agent run."""

    COMPLETED = "COMPLETED"
    PROVIDER_ERROR = "PROVIDER_ERROR"
    MAX_ITERATIONS_REACHED = "MAX_ITERATIONS_REACHED"
    MAX_TOOL_CALLS_REACHED = "MAX_TOOL_CALLS_REACHED"
    MAX_TOKENS_REACHED = "MAX_TOKENS_REACHED"
    OUTPUT_TRUNCATED = "OUTPUT_TRUNCATED"
    AUDIT_ERROR = "AUDIT_ERROR"


DEFAULT_MAX_TOTAL_TOKENS = 64_000
MAX_TOTAL_TOKENS_LIMIT = 1_000_000


@dataclass(frozen=True, slots=True)
class ToolAgentConfiguration:
    """Bounded execution limits for the tool-aware agent."""

    max_iterations: int = 8
    max_tool_calls: int = 6
    # Token cap for one run, checked before every model request: a run
    # can exceed it by at most the usage of one response.
    max_total_tokens: int = DEFAULT_MAX_TOTAL_TOKENS


@dataclass(frozen=True, slots=True)
class ToolAgentTokenUsage:
    """Accumulated token usage for one agent run."""

    input_tokens: int
    output_tokens: int
    total_tokens: int


@dataclass(frozen=True, slots=True)
class ToolAgentRunResult:
    """Immutable result of one tool-aware agent run."""

    run_id: str
    completed: bool
    stop_reason: ToolAgentStopReason
    iterations: int
    tool_call_count: int
    final_content: str | None
    token_usage: ToolAgentTokenUsage
    provider: str | None
    model: str | None
    last_error_type: str | None
    last_error_message: str | None


@dataclass(slots=True)
class _MutableTokenUsage:
    """Internal mutable token accumulator."""

    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0

    def add(
        self,
        usage: ModelUsage,
    ) -> None:
        """Add one provider response usage."""
        self.input_tokens += usage.input_tokens
        self.output_tokens += usage.output_tokens
        self.total_tokens += usage.total_tokens

    def freeze(
        self,
    ) -> ToolAgentTokenUsage:
        """Return an immutable token snapshot."""
        return ToolAgentTokenUsage(
            input_tokens=self.input_tokens,
            output_tokens=self.output_tokens,
            total_tokens=self.total_tokens,
        )


@dataclass(slots=True)
class _RunState:
    """Mutable state of one run, kept so every stop can be reported."""

    run_id: str
    conversation: list[ToolConversationMessage]
    token_usage: _MutableTokenUsage = field(
        default_factory=_MutableTokenUsage
    )
    iteration: int = 0
    tool_call_count: int = 0
    recoverable_retries: int = 0
    seen_call_ids: set[str] = field(default_factory=set)
    provider: str | None = None
    model: str | None = None


class ToolAwareAgentHarness:
    """Run a bounded model-tool loop with confirmation and audit."""

    def __init__(
        self,
        provider: ToolCallingModelProvider,
        dispatcher: ToolDispatcher,
        audit_logger: JsonlAuditLogger,
        configuration: ToolAgentConfiguration | None = None,
    ) -> None:
        self._provider = provider
        self._dispatcher = dispatcher
        self._audit_logger = audit_logger
        self._configuration = _validate_configuration(
            configuration or ToolAgentConfiguration()
        )

    def run(
        self,
        run_id: str,
        user_request: str,
        system_prompt: str,
    ) -> ToolAgentRunResult:
        """Run until final text or an explicit stop condition."""
        validated_run_id = _validate_run_id(run_id)
        validated_user_request = _validate_text(
            user_request,
            field_name="User request",
        )
        validated_system_prompt = _validate_text(
            system_prompt,
            field_name="System prompt",
        )

        state = _RunState(
            run_id=validated_run_id,
            conversation=[
                ToolConversationMessage(
                    role="system",
                    content=validated_system_prompt,
                ),
                ToolConversationMessage(
                    role="user",
                    content=validated_user_request,
                ),
            ],
        )

        # If not even the opening event can be recorded, nothing has
        # run yet: the AuditLoggingError reaches the caller unchanged.
        self._audit_logger.write(
            AuditEvent(
                run_id=validated_run_id,
                step=0,
                event_type=AuditEventType.RUN_STARTED,
                success=True,
                details={
                    "max_iterations": (
                        self._configuration.max_iterations
                    ),
                    "max_tool_calls": (
                        self._configuration.max_tool_calls
                    ),
                    "max_total_tokens": (
                        self._configuration.max_total_tokens
                    ),
                },
            )
        )

        try:
            return self._run_iterations(state)
        except AuditLoggingError as exc:
            # Once the audit trail breaks, no further model request or
            # tool call is made: the run stops with an explicit reason.
            return self._audit_failure(state, exc)

    def _run_iterations(
        self,
        state: _RunState,
    ) -> ToolAgentRunResult:
        """Run the bounded model-tool loop for one validated run."""
        for iteration in range(
            1,
            self._configuration.max_iterations + 1,
        ):
            state.iteration = iteration

            if (
                state.token_usage.total_tokens
                >= self._configuration.max_total_tokens
            ):
                return self._limit_result(
                    state,
                    ToolAgentStopReason.MAX_TOKENS_REACHED,
                )

            self._audit_logger.write(
                AuditEvent(
                    run_id=state.run_id,
                    step=iteration,
                    event_type=AuditEventType.MODEL_REQUEST,
                    details={
                        "message_count": len(state.conversation),
                        "tool_count": len(
                            self._dispatcher.tool_definitions
                        ),
                    },
                )
            )

            try:
                response = self._provider.complete_with_tools(
                    messages=tuple(state.conversation),
                    tools=self._dispatcher.tool_definitions,
                )
            except RecoverableToolCallError as exc:
                if exc.usage is not None:
                    state.token_usage.add(exc.usage)

                failure = self._reject_response(
                    state,
                    error=exc,
                    usage=exc.usage,
                )

                if failure is not None:
                    return failure

                continue
            except (
                ModelProviderError,
                ToolCallingProviderError,
                ValueError,
            ) as exc:
                return self._provider_failure(state, exc)

            state.token_usage.add(response.usage)
            state.provider = response.provider
            state.model = response.model

            self._audit_logger.write(
                AuditEvent(
                    run_id=state.run_id,
                    step=iteration,
                    event_type=AuditEventType.MODEL_RESPONSE,
                    success=True,
                    duration_ms=response.duration_ms,
                    provider=response.provider,
                    model=response.model,
                    input_tokens=response.usage.input_tokens,
                    output_tokens=response.usage.output_tokens,
                    total_tokens=response.usage.total_tokens,
                    details={
                        "finish_reason": response.finish_reason,
                        "tool_call_count": len(
                            response.tool_calls
                        ),
                        "has_content": (
                            response.content is not None
                        ),
                    },
                )
            )

            if response.tool_calls:
                call_ids = [
                    tool_call.call_id
                    for tool_call in response.tool_calls
                ]

                # An ID already used earlier in the conversation would
                # make the conversation invalid after the dispatch:
                # reject it before any tool call runs.
                if any(
                    call_id in state.seen_call_ids
                    for call_id in call_ids
                ):
                    return self._provider_failure(
                        state,
                        ToolCallingProviderError(
                            "Tool call ID already used earlier "
                            "in this run"
                        ),
                    )

                remaining = (
                    self._configuration.max_tool_calls
                    - state.tool_call_count
                )

                if remaining <= 0:
                    return self._limit_result(
                        state,
                        ToolAgentStopReason.MAX_TOOL_CALLS_REACHED,
                    )

                if len(response.tool_calls) > remaining:
                    # Tokens were already counted with MODEL_RESPONSE.
                    failure = self._reject_response(
                        state,
                        error=RecoverableToolCallError(
                            "Model requested more tool calls than "
                            "the run budget allows",
                            reason=(
                                RecoverableToolCallReason
                                .TOO_MANY_TOOL_CALLS
                            ),
                            limit=remaining,
                        ),
                        usage=None,
                    )

                    if failure is not None:
                        return failure

                    continue

                state.seen_call_ids.update(call_ids)
                state.conversation.append(
                    ToolConversationMessage(
                        role="assistant",
                        content=response.content,
                        tool_calls=response.tool_calls,
                    )
                )

                for tool_call in response.tool_calls:
                    dispatch_result = self._dispatcher.dispatch(
                        run_id=state.run_id,
                        step=iteration,
                        tool_call=tool_call,
                    )
                    state.tool_call_count += 1

                    state.conversation.append(
                        ToolConversationMessage(
                            role="tool",
                            content=_serialize_tool_result(
                                dispatch_result
                            ),
                            tool_call_id=tool_call.call_id,
                        )
                    )

                continue

            if response.finish_reason == "length":
                # Text cut by the output limit is not a final answer.
                return self._limit_result(
                    state,
                    ToolAgentStopReason.OUTPUT_TRUNCATED,
                )

            if response.content is not None:
                return self._completed(
                    state,
                    response.content,
                )

        return self._limit_result(
            state,
            ToolAgentStopReason.MAX_ITERATIONS_REACHED,
        )

    def _reject_response(
        self,
        state: _RunState,
        error: RecoverableToolCallError,
        usage: ModelUsage | None,
    ) -> ToolAgentRunResult | None:
        """Reject one whole response; return a result once retries end.

        None of the rejected tool calls runs. The conversation receives a
        fixed assistant turn and a fixed correction, never model text.
        """
        if (
            state.recoverable_retries
            >= MAX_RECOVERABLE_RETRIES
        ):
            return self._provider_failure(
                state,
                error,
                error_usage=usage,
            )

        state.recoverable_retries += 1

        self._audit_logger.write(
            AuditEvent(
                run_id=state.run_id,
                step=state.iteration,
                event_type=(
                    AuditEventType.MODEL_RESPONSE_REJECTED
                ),
                success=False,
                provider=state.provider,
                model=state.model,
                input_tokens=(
                    usage.input_tokens
                    if usage is not None
                    else None
                ),
                output_tokens=(
                    usage.output_tokens
                    if usage is not None
                    else None
                ),
                total_tokens=(
                    usage.total_tokens
                    if usage is not None
                    else None
                ),
                error_type=type(error).__name__,
                details={
                    "reason": error.reason.value,
                    "retry": state.recoverable_retries,
                    "max_retries": MAX_RECOVERABLE_RETRIES,
                },
            )
        )

        state.conversation.append(
            ToolConversationMessage(
                role="assistant",
                content=_REJECTED_RESPONSE_PLACEHOLDER,
            )
        )
        state.conversation.append(
            ToolConversationMessage(
                role="user",
                content=_correction_message(
                    error,
                    remaining_tool_calls=(
                        self._configuration.max_tool_calls
                        - state.tool_call_count
                    ),
                ),
            )
        )

        return None

    def _completed(
        self,
        state: _RunState,
        content: str,
    ) -> ToolAgentRunResult:
        """Return and audit one completed run."""
        state.conversation.append(
            ToolConversationMessage(
                role="assistant",
                content=content,
            )
        )

        self._audit_logger.write(
            AuditEvent(
                run_id=state.run_id,
                step=state.iteration,
                event_type=AuditEventType.STOP_CONDITION,
                success=True,
                details={
                    "reason": (
                        ToolAgentStopReason.COMPLETED.value
                    ),
                },
            )
        )

        self._audit_logger.write(
            AuditEvent(
                run_id=state.run_id,
                step=state.iteration,
                event_type=AuditEventType.RUN_COMPLETED,
                success=True,
                provider=state.provider,
                model=state.model,
                input_tokens=state.token_usage.input_tokens,
                output_tokens=state.token_usage.output_tokens,
                total_tokens=state.token_usage.total_tokens,
                details={
                    "iterations": state.iteration,
                    "tool_call_count": state.tool_call_count,
                },
            )
        )

        return self._result(
            state,
            stop_reason=ToolAgentStopReason.COMPLETED,
            final_content=content,
        )

    def _provider_failure(
        self,
        state: _RunState,
        error: Exception,
        error_usage: ModelUsage | None = None,
    ) -> ToolAgentRunResult:
        """Return and audit one provider failure."""
        error_type = type(error).__name__
        error_message = str(error)

        self._audit_logger.write(
            AuditEvent(
                run_id=state.run_id,
                step=state.iteration,
                event_type=AuditEventType.MODEL_ERROR,
                success=False,
                provider=state.provider,
                model=state.model,
                input_tokens=(
                    error_usage.input_tokens
                    if error_usage is not None
                    else None
                ),
                output_tokens=(
                    error_usage.output_tokens
                    if error_usage is not None
                    else None
                ),
                total_tokens=(
                    error_usage.total_tokens
                    if error_usage is not None
                    else None
                ),
                error_type=error_type,
                details={
                    "error_message": error_message,
                },
            )
        )

        self._audit_logger.write(
            AuditEvent(
                run_id=state.run_id,
                step=state.iteration,
                event_type=AuditEventType.RUN_FAILED,
                success=False,
                error_type=error_type,
                details={
                    "reason": (
                        ToolAgentStopReason
                        .PROVIDER_ERROR.value
                    ),
                },
            )
        )

        return self._result(
            state,
            stop_reason=ToolAgentStopReason.PROVIDER_ERROR,
            error_type=error_type,
            error_message=error_message,
        )

    def _limit_result(
        self,
        state: _RunState,
        reason: ToolAgentStopReason,
    ) -> ToolAgentRunResult:
        """Return and audit a bounded limit stop."""
        self._audit_logger.write(
            AuditEvent(
                run_id=state.run_id,
                step=state.iteration,
                event_type=AuditEventType.STOP_CONDITION,
                success=False,
                details={
                    "reason": reason.value,
                },
            )
        )

        self._audit_logger.write(
            AuditEvent(
                run_id=state.run_id,
                step=state.iteration,
                event_type=AuditEventType.RUN_FAILED,
                success=False,
                details={
                    "reason": reason.value,
                },
            )
        )

        return self._result(state, stop_reason=reason)

    def _audit_failure(
        self,
        state: _RunState,
        error: AuditLoggingError,
    ) -> ToolAgentRunResult:
        """Close a run whose audit trail could not be written.

        A closing event is attempted once. If the audit is not writable
        at all, the result still carries AUDIT_ERROR and the caller must
        report that the audit log is incomplete.
        """
        error_type = type(error).__name__
        error_message = str(error)

        try:
            self._audit_logger.write(
                AuditEvent(
                    run_id=state.run_id,
                    step=state.iteration,
                    event_type=AuditEventType.RUN_FAILED,
                    success=False,
                    error_type=error_type,
                    details={
                        "reason": (
                            ToolAgentStopReason.AUDIT_ERROR.value
                        ),
                    },
                )
            )
        except AuditLoggingError:
            error_message += "; closing audit event not recorded"

        return self._result(
            state,
            stop_reason=ToolAgentStopReason.AUDIT_ERROR,
            error_type=error_type,
            error_message=error_message,
        )

    def _result(
        self,
        state: _RunState,
        stop_reason: ToolAgentStopReason,
        final_content: str | None = None,
        error_type: str | None = None,
        error_message: str | None = None,
    ) -> ToolAgentRunResult:
        """Build the immutable run result from the current state."""
        return ToolAgentRunResult(
            run_id=state.run_id,
            completed=(
                stop_reason is ToolAgentStopReason.COMPLETED
            ),
            stop_reason=stop_reason,
            iterations=state.iteration,
            tool_call_count=state.tool_call_count,
            final_content=final_content,
            token_usage=state.token_usage.freeze(),
            provider=state.provider,
            model=state.model,
            last_error_type=error_type,
            last_error_message=error_message,
        )


def _correction_message(
    error: RecoverableToolCallError,
    remaining_tool_calls: int,
) -> str:
    """Return a fixed correction text that never echoes model output.

    For too many calls, the stated limit is computed by the harness as
    the lower of the provider per-response limit and the tool calls
    still available in this run.
    """
    if (
        error.reason
        is not RecoverableToolCallReason.TOO_MANY_TOOL_CALLS
    ):
        return _INVALID_ARGUMENTS_CORRECTION

    if remaining_tool_calls <= 0:
        return _TOOL_BUDGET_EXHAUSTED_CORRECTION

    limit = remaining_tool_calls
    per_response_limit = error.limit

    if (
        isinstance(per_response_limit, int)
        and not isinstance(per_response_limit, bool)
        and per_response_limit > 0
    ):
        limit = min(limit, per_response_limit)

    return _TOO_MANY_CALLS_CORRECTION.format(limit=limit)


def _serialize_tool_result(
    result: ToolDispatchResult,
) -> str:
    """Serialize one bounded tool result for the model."""
    return json.dumps(
        {
            "status": result.status.value,
            "content": result.content,
            "structured_content": (
                result.structured_content
            ),
            "error_type": result.error_type,
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def _validate_configuration(
    configuration: ToolAgentConfiguration,
) -> ToolAgentConfiguration:
    """Validate bounded agent-loop limits."""
    if (
        not isinstance(configuration.max_iterations, int)
        or isinstance(configuration.max_iterations, bool)
        or not 1 <= configuration.max_iterations <= 8
    ):
        raise ValueError(
            "Maximum iterations must be between 1 and 8"
        )

    if (
        not isinstance(configuration.max_tool_calls, int)
        or isinstance(configuration.max_tool_calls, bool)
        or not 1 <= configuration.max_tool_calls <= 32
    ):
        raise ValueError(
            "Maximum tool calls must be between 1 and 32"
        )

    if (
        not isinstance(configuration.max_total_tokens, int)
        or isinstance(configuration.max_total_tokens, bool)
        or not 1
        <= configuration.max_total_tokens
        <= MAX_TOTAL_TOKENS_LIMIT
    ):
        raise ValueError(
            "Maximum total tokens must be between 1 and "
            f"{MAX_TOTAL_TOKENS_LIMIT}"
        )

    return configuration


def _validate_run_id(
    raw_value: str,
) -> str:
    """Validate one canonical run ID."""
    if not raw_value or raw_value != raw_value.strip():
        raise ValueError(
            "Run ID must be non-blank without whitespace"
        )

    if len(raw_value) > 100:
        raise ValueError(
            "Run ID exceeds the maximum length"
        )

    return raw_value


def _validate_text(
    raw_value: str,
    field_name: str,
) -> str:
    """Validate bounded non-blank harness text."""
    if not raw_value or not raw_value.strip():
        raise ValueError(
            f"{field_name} cannot be blank"
        )

    if len(raw_value) > 100_000:
        raise ValueError(
            f"{field_name} exceeds the maximum length"
        )

    return raw_value