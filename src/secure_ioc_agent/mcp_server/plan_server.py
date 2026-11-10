"""MCP server for validated decision-plan creation."""

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.backend.decision_plan_service import (
    DecisionPlanDetails,
    DecisionPlanError,
    DecisionPlanOperation,
)
from secure_ioc_agent.backend.decision_plan_service import (
    create_decision_plan as create_backend_decision_plan,
)
from secure_ioc_agent.backend.decision_validation import (
    CustomerDecisionAction,
    CustomerIndicatorDecision,
    DecisionValidationError,
    validate_indicator_decisions,
)
from secure_ioc_agent.backend.message_eligibility import (
    MessageEligibilityError,
    require_message_eligible_for_plan,
)
from secure_ioc_agent.backend.sender_validation import (
    MessageSenderValidationError,
)
from secure_ioc_agent.ingestion.indicator import Indicator
from secure_ioc_agent.ingestion.indicator_validator import (
    IndicatorValidationError,
)
from secure_ioc_agent.mcp_server.clock import Clock, read_clock, system_clock

PLAN_TOOL_NAMES = (
    "create_decision_plan",
)


class PlanDecisionToolInput(BaseModel):
    """One structured decision used to create a decision plan."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
    )

    indicator_type: str
    normalized_value: str
    action: str
    reason: str | None = None


class PlanOperationToolOutput(BaseModel):
    """One immutable operation included in a decision plan."""

    model_config = ConfigDict(frozen=True)

    indicator_type: str
    normalized_value: str
    action: str
    reason: str | None
    valid_until: str | None


class DecisionPlanToolOutput(BaseModel):
    """Structured immutable decision plan returned through MCP."""

    model_config = ConfigDict(frozen=True)

    plan_id: str
    request_id: str
    message_id: str
    customer_id: str
    request_version: int
    status: str
    operation_count: int
    operations: tuple[PlanOperationToolOutput, ...]
    payload_hash: str
    created_at: str


def create_plan_server(
    session_factory: sessionmaker[Session],
    server: MCPServer[None] | None = None,
    clock: Clock = system_clock,
) -> MCPServer:
    """Create or extend an MCP server with decision-plan creation.

    The creation timestamp, and therefore the expiry of exceptions, comes
    from the server clock and is never accepted from the caller.
    """
    if server is None:
        server = MCPServer(
            "secure-ioc-agent-plan",
            instructions=(
                "Validate structured IOC decisions and create "
                "immutable decision plans awaiting explicit human "
                "approval. This server cannot approve plans, consume "
                "approvals, apply plans, or modify blocklists and "
                "exception lists."
            ),
        )

    @server.tool(
        name="create_decision_plan",
        title="Create decision plan",
    )
    def create_decision_plan_tool(
        plan_id: str,
        message_id: str,
        request_id: str,
        decisions: list[PlanDecisionToolInput],
    ) -> DecisionPlanToolOutput:
        """Validate decisions and persist one immutable approval plan."""
        validated_plan_id = _require_non_blank_text(
            plan_id,
            field_name="plan_id",
        )
        validated_message_id = _require_non_blank_text(
            message_id,
            field_name="message_id",
        )
        validated_request_id = _require_non_blank_text(
            request_id,
            field_name="request_id",
        )
        if not decisions:
            raise ToolError(
                "decisions must contain at least one item"
            )

        domain_decisions = tuple(
            _to_domain_decision(decision)
            for decision in decisions
        )

        with session_factory() as session:
            try:
                parsed_created_at = read_clock(clock)

                validation_result = validate_indicator_decisions(
                    session=session,
                    request_id=validated_request_id,
                    decisions=domain_decisions,
                    at_time=parsed_created_at,
                )

                plan_details = create_backend_decision_plan(
                    session=session,
                    plan_id=validated_plan_id,
                    message_id=validated_message_id,
                    validation_result=validation_result,
                    created_at=parsed_created_at,
                )

                # Checked before commit: a rejected message leaves no plan.
                require_message_eligible_for_plan(
                    session=session,
                    message_id=validated_message_id,
                    request_id=validated_request_id,
                    indicators=(
                        decision.indicator
                        for decision in domain_decisions
                    ),
                )

                session.commit()
            except (
                DecisionPlanError,
                DecisionValidationError,
                MessageEligibilityError,
                MessageSenderValidationError,
            ) as exc:
                session.rollback()
                raise ToolError(str(exc)) from exc
            except Exception:
                session.rollback()
                raise

        return _to_tool_output(plan_details)

    return server


def _to_domain_decision(
    decision: PlanDecisionToolInput,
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
        reason=_normalize_reason(decision.reason),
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
    """Return stripped non-blank MCP input."""
    value = raw_value.strip()

    if not value:
        raise ToolError(
            f"{field_name} must be a non-blank string"
        )

    return value


def _operation_to_tool_output(
    operation: DecisionPlanOperation,
) -> PlanOperationToolOutput:
    """Convert one immutable operation to MCP output."""
    return PlanOperationToolOutput(
        indicator_type=operation.indicator_type,
        normalized_value=operation.normalized_value,
        action=operation.action.value,
        reason=operation.reason,
        valid_until=(
            operation.valid_until.isoformat()
            if operation.valid_until is not None
            else None
        ),
    )


def _to_tool_output(
    details: DecisionPlanDetails,
) -> DecisionPlanToolOutput:
    """Convert an immutable decision plan to MCP output."""
    return DecisionPlanToolOutput(
        plan_id=details.plan_id,
        request_id=details.request_id,
        message_id=details.message_id,
        customer_id=details.customer_id,
        request_version=details.request_version,
        status=details.status.value,
        operation_count=len(details.operations),
        operations=tuple(
            _operation_to_tool_output(operation)
            for operation in details.operations
        ),
        payload_hash=details.payload_hash,
        created_at=details.created_at.isoformat(),
    )