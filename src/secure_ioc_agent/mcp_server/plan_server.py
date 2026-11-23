"""MCP server for validated decision-plan creation."""

from datetime import datetime

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ConfigDict
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.backend.database import begin_immediate_transaction
from secure_ioc_agent.backend.decision_plan_service import (
    DecisionPlanDetails,
    DecisionPlanError,
    DecisionPlanIdConflictError,
    DecisionPlanOperation,
    next_decision_plan_id,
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
from secure_ioc_agent.mcp_server.input_limits import (
    require_decision_count,
    require_lookup_text,
)
from secure_ioc_agent.mcp_server.strict_arguments import (
    forbid_extra_tool_arguments,
)

PLAN_TOOL_NAMES = (
    "create_decision_plan",
)
# Attempts to assign a free plan ID when concurrent creations collide.
MAX_PLAN_ID_ATTEMPTS = 3


class PlanDecisionToolInput(BaseModel):
    """One structured decision used to create a decision plan.

    There is no reason field: the motivation of an exception is quoted
    by the server from the stored message, and an undeclared field such
    as ``reason`` is refused.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
    )

    indicator_type: str
    normalized_value: str
    action: str


class PlanOperationToolOutput(BaseModel):
    """One immutable operation included in a decision plan.

    The model never reads message text: for an exception the result only
    says that the customer's quotation was recorded and how long it is.
    """

    model_config = ConfigDict(frozen=True)

    indicator_type: str
    normalized_value: str
    action: str
    customer_statement_recorded: bool
    customer_statement_length: int | None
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
        message_id: str,
        request_id: str,
        decisions: list[PlanDecisionToolInput],
    ) -> DecisionPlanToolOutput:
        """Validate decisions and persist one immutable approval plan.

        The plan ID is assigned by the server and returned in the result.
        """
        validated_message_id = _require_non_blank_text(
            message_id,
            field_name="message_id",
        )
        validated_request_id = _require_non_blank_text(
            request_id,
            field_name="request_id",
        )
        require_decision_count(decisions)

        domain_decisions = tuple(
            _to_domain_decision(decision)
            for decision in decisions
        )
        parsed_created_at = read_clock(clock)

        for _attempt in range(MAX_PLAN_ID_ATTEMPTS):
            try:
                plan_details = _create_plan_once(
                    session_factory=session_factory,
                    message_id=validated_message_id,
                    request_id=validated_request_id,
                    decisions=domain_decisions,
                    created_at=parsed_created_at,
                )
            except _PlanIdConflict:
                continue

            return _to_tool_output(plan_details)

        raise ToolError(
            "No free plan ID could be assigned; no plan was created, "
            "retry later"
        )

    forbid_extra_tool_arguments(server)

    return server


class _PlanIdConflict(Exception):
    """The generated plan ID was taken by a concurrent creation."""


def _create_plan_once(
    session_factory: sessionmaker[Session],
    message_id: str,
    request_id: str,
    decisions: tuple[CustomerIndicatorDecision, ...],
    created_at: datetime,
) -> DecisionPlanDetails:
    """Run one complete creation transaction with a new plan ID.

    The identifier is computed inside the same transaction that inserts
    the plan. A collision with a concurrent creation rolls everything
    back and is reported to the caller, which retries from the start.
    """
    with session_factory() as session:
        try:
            # Write lock first: the request status and version, the
            # message eligibility and the next plan ID are read under the
            # same lock that inserts the plan, so a request being closed
            # by a concurrent application cannot receive a new plan.
            begin_immediate_transaction(session)
            validation_result = validate_indicator_decisions(
                session=session,
                request_id=request_id,
                decisions=decisions,
                at_time=created_at,
                message_id=message_id,
            )

            plan_details = create_backend_decision_plan(
                session=session,
                plan_id=next_decision_plan_id(session),
                message_id=message_id,
                validation_result=validation_result,
                created_at=created_at,
            )

            # Checked before commit: a rejected message leaves no plan.
            require_message_eligible_for_plan(
                session=session,
                message_id=message_id,
                request_id=request_id,
                indicators=(
                    decision.indicator
                    for decision in decisions
                ),
            )

            session.commit()
        except (DecisionPlanIdConflictError, IntegrityError) as exc:
            session.rollback()
            raise _PlanIdConflict from exc
        except (
            DecisionPlanError,
            DecisionValidationError,
            MessageEligibilityError,
            MessageSenderValidationError,
        ) as exc:
            session.rollback()
            raise ToolError(str(exc)) from exc
        except OperationalError as exc:
            session.rollback()
            raise ToolError(
                "Database is busy; no plan was created, retry later"
            ) from exc
        except Exception:
            session.rollback()
            raise

    return plan_details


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
    )


def _require_non_blank_text(
    raw_value: str,
    field_name: str,
) -> str:
    """Return stripped, printable and bounded MCP input."""
    return require_lookup_text(
        raw_value,
        field_name=field_name,
    )

def _operation_to_tool_output(
    operation: DecisionPlanOperation,
) -> PlanOperationToolOutput:
    """Convert one immutable operation to MCP output."""
    return PlanOperationToolOutput(
        indicator_type=operation.indicator_type,
        normalized_value=operation.normalized_value,
        action=operation.action.value,
        customer_statement_recorded=(
            operation.customer_statement is not None
        ),
        customer_statement_length=(
            len(operation.customer_statement.text)
            if operation.customer_statement is not None
            else None
        ),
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