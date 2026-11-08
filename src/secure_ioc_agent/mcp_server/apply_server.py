"""MCP server for applying explicitly approved decision plans."""

from datetime import datetime

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.backend.approval_service import PlanApprovalError
from secure_ioc_agent.backend.plan_application_service import (
    AppliedOperationDetails,
    PlanApplicationError,
    PlanApplicationResult,
)
from secure_ioc_agent.backend.plan_application_service import (
    apply_approved_decision_plan as apply_backend_decision_plan,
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
    applied_at: str
    operation_count: int
    operations: tuple[AppliedOperationToolOutput, ...]


def create_apply_server(
    session_factory: sessionmaker[Session],
    server: MCPServer[None] | None = None,
) -> MCPServer:
    """Create or extend an MCP server with approved-plan application."""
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
        applied_at: str,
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
        parsed_applied_at = _parse_iso_datetime(
            applied_at,
            field_name="applied_at",
        )

        with session_factory() as session:
            try:
                result = apply_backend_decision_plan(
                    session=session,
                    plan_id=validated_plan_id,
                    approval_id=validated_approval_id,
                    approved_payload_hash=validated_payload_hash,
                    applied_at=parsed_applied_at,
                )
                session.commit()
            except (
                PlanApplicationError,
                PlanApprovalError,
            ) as exc:
                session.rollback()
                raise ToolError(str(exc)) from exc
            except Exception:
                session.rollback()
                raise

        return _to_tool_output(result)

    return server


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
        applied_at=result.applied_at.isoformat(),
        operation_count=len(result.operations),
        operations=tuple(
            _operation_to_tool_output(operation)
            for operation in result.operations
        ),
    )