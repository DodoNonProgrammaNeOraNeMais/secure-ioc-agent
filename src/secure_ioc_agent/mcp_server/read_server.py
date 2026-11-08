"""Read-only MCP server for validation requests and sender verification."""

from datetime import datetime

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.backend.repositories import (
    ValidationRequestDetails,
    get_validation_request,
)
from secure_ioc_agent.backend.sender_validation import (
    SenderValidationResult,
    validate_message_sender,
)


class IndicatorToolOutput(BaseModel):
    """Structured IOC exposed by the MCP read tool."""

    model_config = ConfigDict(frozen=True)

    indicator_id: str
    indicator_type: str
    normalized_value: str
    proposed_action: str


class ValidationRequestToolOutput(BaseModel):
    """Structured validation-request output exposed through MCP."""

    model_config = ConfigDict(frozen=True)

    request_id: str
    customer_id: str
    customer_name: str
    status: str
    version: int
    indicators: tuple[IndicatorToolOutput, ...]


class SenderValidationToolOutput(BaseModel):
    """Structured sender-validation result exposed through MCP."""

    model_config = ConfigDict(frozen=True)

    request_found: bool
    normalized_sender: str | None
    customer_match: bool
    authorized_contact: bool
    valid_at_message_time: bool
    authentication_verified: bool
    contact_id: str | None


def create_read_server(
    session_factory: sessionmaker[Session],
) -> MCPServer:
    """Create a read-only MCP server bound to a session factory."""
    server: MCPServer[None] = MCPServer(
        "secure-ioc-agent-read",
        instructions=(
            "Read validation requests and verify declared customer "
            "message senders. This server exposes no write operations."
        ),
    )

    @server.tool(
        name="get_validation_request",
        title="Get validation request",
    )
    def get_validation_request_tool(
        request_id: str,
    ) -> ValidationRequestToolOutput:
        """Return one validation request and its original indicators."""
        validated_request_id = request_id.strip()

        if not validated_request_id:
            raise ToolError(
                "request_id must be a non-blank string"
            )

        with session_factory() as session:
            details = get_validation_request(
                session,
                validated_request_id,
            )

        if details is None:
            raise ToolError(
                f"Validation request not found: {validated_request_id}"
            )

        return _to_request_tool_output(details)

    @server.tool(
        name="validate_message_sender",
        title="Validate message sender",
    )
    def validate_message_sender_tool(
        request_id: str,
        sender: str,
        received_at: str,
    ) -> SenderValidationToolOutput:
        """Validate sender coherence for one validation request."""
        validated_request_id = request_id.strip()

        if not validated_request_id:
            raise ToolError(
                "request_id must be a non-blank string"
            )

        validated_sender = sender.strip()

        if not validated_sender:
            raise ToolError(
                "sender must be a non-blank string"
            )

        parsed_received_at = _parse_received_at(
            received_at
        )

        with session_factory() as session:
            result = validate_message_sender(
                session=session,
                request_id=validated_request_id,
                sender=validated_sender,
                received_at=parsed_received_at,
            )

        return _to_sender_tool_output(result)

    return server


def _parse_received_at(raw_value: str) -> datetime:
    """Parse an ISO timestamp containing timezone information."""
    value = raw_value.strip()

    if not value:
        raise ToolError(
            "received_at must be a non-blank ISO timestamp"
        )

    try:
        parsed_value = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ToolError(
            "received_at must be a valid ISO timestamp"
        ) from exc

    if parsed_value.tzinfo is None:
        raise ToolError(
            "received_at must include timezone information"
        )

    return parsed_value


def _to_request_tool_output(
    details: ValidationRequestDetails,
) -> ValidationRequestToolOutput:
    """Convert an immutable request DTO to MCP output."""
    return ValidationRequestToolOutput(
        request_id=details.request_id,
        customer_id=details.customer_id,
        customer_name=details.customer_name,
        status=details.status.value,
        version=details.version,
        indicators=tuple(
            IndicatorToolOutput(
                indicator_id=item.indicator_id,
                indicator_type=item.indicator_type.value,
                normalized_value=item.normalized_value,
                proposed_action=item.proposed_action.value,
            )
            for item in details.indicators
        ),
    )


def _to_sender_tool_output(
    result: SenderValidationResult,
) -> SenderValidationToolOutput:
    """Convert sender validation to structured MCP output."""
    return SenderValidationToolOutput(
        request_found=result.request_found,
        normalized_sender=result.normalized_sender,
        customer_match=result.customer_match,
        authorized_contact=result.authorized_contact,
        valid_at_message_time=result.valid_at_message_time,
        authentication_verified=result.authentication_verified,
        contact_id=result.contact_id,
    )