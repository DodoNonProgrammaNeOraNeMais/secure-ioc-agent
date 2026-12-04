"""MCP tool registration for deterministic IOC decision validation."""

from typing import Protocol

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.backend.decision_validation import (
    CustomerDecisionAction,
    CustomerIndicatorDecision,
    DecisionValidationError,
    DecisionValidationResult,
    validate_indicator_decisions,
)
from secure_ioc_agent.ingestion.indicator import Indicator
from secure_ioc_agent.ingestion.indicator_validator import (
    IndicatorValidationError,
)
from secure_ioc_agent.mcp_server.clock import Clock, read_clock, system_clock
from secure_ioc_agent.mcp_server.input_limits import (
    require_decision_count,
    require_lookup_text,
)


class CustomerDecisionToolInput(BaseModel):
    """One structured customer IOC decision received through MCP."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
    )

    indicator_type: str
    normalized_value: str
    action: str


class ValidatedDecisionToolOutput(BaseModel):
    """Deterministic result for one submitted IOC decision."""

    model_config = ConfigDict(frozen=True)

    indicator_type: str
    normalized_value: str
    action: str
    status: str
    blocking: bool


class DecisionValidationToolOutput(BaseModel):
    """Structured deterministic validation result exposed through MCP."""

    model_config = ConfigDict(frozen=True)

    request_id: str
    customer_id: str
    has_blocking_errors: bool
    decisions: tuple[ValidatedDecisionToolOutput, ...]


def register_decision_validation_tool(
    server: MCPServer[None],
    session_factory: sessionmaker[Session],
    clock: Clock = system_clock,
) -> None:
    """Register the non-writing decision-validation MCP tool.

    Decisions are evaluated against the security lists at the current
    server time; the caller cannot choose the evaluation instant.
    """

    @server.tool(
        name="validate_indicator_decisions",
        title="Validate indicator decisions",
    )
    def validate_indicator_decisions_tool(
        message_id: str,
        request_id: str,
        decisions: list[CustomerDecisionToolInput],
    ) -> DecisionValidationToolOutput:
        """Validate structured customer decisions without writing data.

        An EXCEPTION is refused unless the stored message explicitly asks
        for it.
        """
        validated_message_id = require_lookup_text(
            message_id,
            field_name="message_id",
        )
        validated_request_id = require_lookup_text(
            request_id,
            field_name="request_id",
        )
        evaluated_at = read_clock(clock)

        require_decision_count(decisions)

        try:
            domain_decisions = tuple(
                to_domain_decision(decision)
                for decision in decisions
            )

            with session_factory() as session:
                result = validate_indicator_decisions(
                    session=session,
                    request_id=validated_request_id,
                    decisions=domain_decisions,
                    at_time=evaluated_at,
                    message_id=validated_message_id,
                )
        except (
            DecisionValidationError,
            IndicatorValidationError,
        ) as exc:
            raise ToolError(str(exc)) from exc
        except ValueError as exc:
            raise ToolError(
                f"Invalid decision value: {exc}"
            ) from exc

        return _to_tool_output(result)


class DecisionFields(Protocol):
    """Fields of one decision as received by the validation and plan tools."""

    @property
    def indicator_type(self) -> str: ...

    @property
    def normalized_value(self) -> str: ...

    @property
    def action(self) -> str: ...


def to_domain_decision(
    decision: DecisionFields,
) -> CustomerIndicatorDecision:
    """Convert strict MCP input to a validated domain decision."""
    try:
        indicator = Indicator.from_raw(
            indicator_type=decision.indicator_type,
            value=decision.normalized_value,
        )
    except IndicatorValidationError as exc:
        raise ToolError(
            f"Invalid indicator: {exc}"
        ) from exc

    try:
        action = CustomerDecisionAction(
            decision.action
        )
    except ValueError as exc:
        raise ToolError(
            "action must be BLOCK, EXCEPTION, or PENDING"
        ) from exc

    return CustomerIndicatorDecision(
        indicator=indicator,
        action=action,
    )


def _indicator_value(indicator: Indicator) -> str:
    """Return the validated string value of an IOC."""
    if not isinstance(indicator.value, str):
        raise ToolError(
            "Validated indicator value must be a string"
        )

    return indicator.value


def _to_tool_output(
    result: DecisionValidationResult,
) -> DecisionValidationToolOutput:
    """Convert domain validation results to structured MCP output."""
    return DecisionValidationToolOutput(
        request_id=result.request_id,
        customer_id=result.customer_id,
        has_blocking_errors=result.has_blocking_errors,
        decisions=tuple(
            ValidatedDecisionToolOutput(
                indicator_type=(
                    decision.indicator.indicator_type.value
                ),
                normalized_value=_indicator_value(
                    decision.indicator
                ),
                action=decision.action.value,
                status=decision.status.value,
                blocking=decision.blocking,
            )
            for decision in result.decisions
        ),
    )
