"""MCP tool registration for deterministic IOC decision validation."""

from datetime import datetime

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


class CustomerDecisionToolInput(BaseModel):
    """One structured customer IOC decision received through MCP."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
    )

    indicator_type: str
    normalized_value: str
    action: str
    reason: str | None = None


class ValidatedDecisionToolOutput(BaseModel):
    """Deterministic result for one submitted IOC decision."""

    model_config = ConfigDict(frozen=True)

    indicator_type: str
    normalized_value: str
    action: str
    status: str
    reason: str | None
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
) -> None:
    """Register the non-writing decision-validation MCP tool."""

    @server.tool(
        name="validate_indicator_decisions",
        title="Validate indicator decisions",
    )
    def validate_indicator_decisions_tool(
        request_id: str,
        at_time: str,
        decisions: list[CustomerDecisionToolInput],
    ) -> DecisionValidationToolOutput:
        """Validate structured customer decisions without writing data."""
        validated_request_id = _require_non_blank_text(
            request_id,
            field_name="request_id",
        )
        parsed_at_time = _parse_iso_datetime(
            at_time,
            field_name="at_time",
        )

        if not decisions:
            raise ToolError(
                "decisions must contain at least one item"
            )

        try:
            domain_decisions = tuple(
                _to_domain_decision(decision)
                for decision in decisions
            )

            with session_factory() as session:
                result = validate_indicator_decisions(
                    session=session,
                    request_id=validated_request_id,
                    decisions=domain_decisions,
                    at_time=parsed_at_time,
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


def _to_domain_decision(
    decision: CustomerDecisionToolInput,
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

    reason = _normalize_reason(decision.reason)

    return CustomerIndicatorDecision(
        indicator=indicator,
        action=action,
        reason=reason,
    )


def _normalize_reason(
    raw_value: str | None,
) -> str | None:
    """Normalize an optional customer decision reason."""
    if raw_value is None:
        return None

    value = raw_value.strip()

    if not value:
        return None

    return value


def _require_non_blank_text(
    raw_value: str,
    field_name: str,
) -> str:
    """Return stripped non-blank tool input."""
    value = raw_value.strip()

    if not value:
        raise ToolError(
            f"{field_name} must be a non-blank string"
        )

    return value


def _parse_iso_datetime(
    raw_value: str,
    field_name: str,
) -> datetime:
    """Parse an ISO timestamp containing timezone information."""
    value = _require_non_blank_text(
        raw_value,
        field_name=field_name,
    )

    try:
        parsed_value = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ToolError(
            f"{field_name} must be a valid ISO timestamp"
        ) from exc

    if parsed_value.tzinfo is None:
        raise ToolError(
            f"{field_name} must include timezone information"
        )

    return parsed_value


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
                reason=decision.reason,
                blocking=decision.blocking,
            )
            for decision in result.decisions
        ),
    )