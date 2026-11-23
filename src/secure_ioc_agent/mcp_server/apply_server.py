"""MCP server for applying explicitly approved decision plans."""

from collections.abc import Iterator
from contextlib import contextmanager

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ConfigDict
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.backend.approval_service import (
    PlanApprovalError,
    PlanApprovalExpiredError,
    expire_plan_approval,
)
from secure_ioc_agent.backend.database import begin_immediate_transaction
from secure_ioc_agent.backend.plan_application_service import (
    AppliedOperationDetails,
    PlanApplicationError,
    PlanApplicationResult,
    retire_stale_plan,
)
from secure_ioc_agent.backend.plan_application_service import (
    apply_approved_decision_plan as apply_backend_decision_plan,
)
from secure_ioc_agent.mcp_server.clock import Clock, read_clock, system_clock
from secure_ioc_agent.mcp_server.input_limits import (
    require_lookup_text,
)
from secure_ioc_agent.mcp_server.strict_arguments import (
    forbid_extra_tool_arguments,
)

APPLY_TOOL_NAMES = (
    "apply_approved_decision_plan",
)


class AppliedOperationToolOutput(BaseModel):
    """One security-list operation applied by an approved plan."""

    model_config = ConfigDict(frozen=True)

    entry_id: str
    indicator_id: str
    indicator_type: str
    normalized_value: str
    action: str


class PlanApplicationToolOutput(BaseModel):
    """Structured result of an atomically applied decision plan."""

    model_config = ConfigDict(frozen=True)

    plan_id: str
    approval_id: str
    request_id: str
    customer_id: str
    new_request_version: int
    request_status: str
    request_closed: bool
    applied_at: str
    operation_count: int
    operations: tuple[AppliedOperationToolOutput, ...]


def create_apply_server(
    session_factory: sessionmaker[Session],
    server: MCPServer[None] | None = None,
    clock: Clock = system_clock,
) -> MCPServer:
    """Create or extend an MCP server with approved-plan application.

    The application instant comes from the server clock, so the approval
    TTL cannot be bypassed by declaring an earlier timestamp.
    """
    if server is None:
        server = MCPServer(
            "secure-ioc-agent-apply",
            instructions=(
                "Apply an immutable decision plan only when a "
                "separate human approval already exists, matches the "
                "payload hash, has not expired, and has not been "
                "consumed. This server cannot create plans or record "
                "human approvals."
            ),
        )

    @server.tool(
        name="apply_approved_decision_plan",
        title="Apply approved decision plan",
    )
    def apply_approved_decision_plan_tool(
        plan_id: str,
        approval_id: str,
        approved_payload_hash: str,
    ) -> PlanApplicationToolOutput:
        """Atomically apply one explicitly approved decision plan."""
        validated_plan_id = _require_non_blank_text(
            plan_id,
            field_name="plan_id",
        )
        validated_approval_id = _require_non_blank_text(
            approval_id,
            field_name="approval_id",
        )
        validated_payload_hash = _validate_payload_hash(
            approved_payload_hash
        )
        parsed_applied_at = read_clock(clock)

        with session_factory() as session:
            try:
                # Write lock first: every check of the application runs
                # inside the transaction that writes, so a concurrent
                # application waits and then sees the committed state.
                begin_immediate_transaction(session)
                result = apply_backend_decision_plan(
                    session=session,
                    plan_id=validated_plan_id,
                    approval_id=validated_approval_id,
                    approved_payload_hash=validated_payload_hash,
                    applied_at=parsed_applied_at,
                )
                session.commit()
            except PlanApprovalExpiredError as exc:
                session.rollback()

                with _busy_database_as_tool_error(session):
                    begin_immediate_transaction(session)
                    expire_plan_approval(
                        session=session,
                        approval_id=validated_approval_id,
                        plan_id=validated_plan_id,
                        at_time=parsed_applied_at,
                    )
                    session.commit()

                raise ToolError(
                    f"{exc}; the decision plan is now EXPIRED and a new "
                    "plan must be created and approved"
                ) from exc
            except (
                PlanApplicationError,
                PlanApprovalError,
            ) as exc:
                session.rollback()

                # The plan state is read again under the write lock: a
                # concurrent application may have just applied it.
                with _busy_database_as_tool_error(session):
                    begin_immediate_transaction(session)
                    retired = retire_stale_plan(
                        session=session,
                        plan_id=validated_plan_id,
                    )

                    if retired:
                        session.commit()
                    else:
                        session.rollback()

                if retired:
                    raise ToolError(
                        f"{exc}; the decision plan is now FAILED and can "
                        "never be applied"
                    ) from exc

                raise ToolError(str(exc)) from exc
            except OperationalError as exc:
                session.rollback()
                raise ToolError(BUSY_DATABASE_MESSAGE) from exc
            except IntegrityError as exc:
                session.rollback()
                raise ToolError(
                    "Decision plan conflicts with a database constraint "
                    "and was not applied"
                ) from exc
            except Exception:
                session.rollback()
                raise

        return _to_tool_output(result)

    forbid_extra_tool_arguments(server)

    return server


BUSY_DATABASE_MESSAGE = "Database is busy; the plan was not applied, retry later"


@contextmanager
def _busy_database_as_tool_error(session: Session) -> Iterator[None]:
    """Report a lock timeout of a follow-up transaction as a tool error."""
    try:
        yield
    except OperationalError as exc:
        session.rollback()
        raise ToolError(BUSY_DATABASE_MESSAGE) from exc


def _require_non_blank_text(
    raw_value: str,
    field_name: str,
) -> str:
    """Return stripped, printable and bounded MCP input."""
    return require_lookup_text(
        raw_value,
        field_name=field_name,
    )

def _validate_payload_hash(
    raw_value: str,
) -> str:
    """Validate a lowercase SHA-256 payload hash."""
    value = raw_value.strip()

    if (
        len(value) != 64
        or any(
            character not in "0123456789abcdef"
            for character in value
        )
    ):
        raise ToolError(
            "approved_payload_hash must be a lowercase "
            "SHA-256 value"
        )

    return value


def _operation_to_tool_output(
    operation: AppliedOperationDetails,
) -> AppliedOperationToolOutput:
    """Convert one applied operation to MCP output."""
    return AppliedOperationToolOutput(
        entry_id=operation.entry_id,
        indicator_id=operation.indicator_id,
        indicator_type=operation.indicator_type.value,
        normalized_value=operation.normalized_value,
        action=operation.action.value,
    )


def _to_tool_output(
    result: PlanApplicationResult,
) -> PlanApplicationToolOutput:
    """Convert an atomic application result to MCP output."""
    return PlanApplicationToolOutput(
        plan_id=result.plan_id,
        approval_id=result.approval_id,
        request_id=result.request_id,
        customer_id=result.customer_id,
        new_request_version=result.new_request_version,
        request_status=result.request_status,
        request_closed=result.request_closed,
        applied_at=result.applied_at.isoformat(),
        operation_count=len(result.operations),
        operations=tuple(
            _operation_to_tool_output(operation)
            for operation in result.operations
        ),
    )