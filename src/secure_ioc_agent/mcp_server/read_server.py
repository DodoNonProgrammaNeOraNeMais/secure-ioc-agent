"""Read-only MCP server for the secure IOC workflow."""

from datetime import datetime

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.backend.repositories import (
    ValidationRequestDetails,
    get_validation_request,
)
from secure_ioc_agent.backend.security_list_repository import (
    CustomerSecurityLists,
    get_customer_security_lists,
)
from secure_ioc_agent.backend.sender_validation import (
    SenderValidationResult,
    validate_message_sender,
)


class IndicatorToolOutput(BaseModel):
    """Structured IOC exposed by the MCP read tools."""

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


class BlocklistEntryToolOutput(BaseModel):
    """Structured active blocklist entry exposed through MCP."""

    model_config = ConfigDict(frozen=True)

    entry_id: str
    indicator_id: str
    indicator_type: str
    normalized_value: str
    source_request_id: str
    created_at: str


class ExceptionEntryToolOutput(BaseModel):
    """Structured active exception entry exposed through MCP."""

    model_config = ConfigDict(frozen=True)

    entry_id: str
    indicator_id: str
    indicator_type: str
    normalized_value: str
    reason: str
    valid_from: str
    valid_until: str | None
    source_request_id: str


class CustomerSecurityListsToolOutput(BaseModel):
    """Structured active security-list state exposed through MCP."""

    model_config = ConfigDict(frozen=True)

    customer_id: str
    customer_found: bool
    evaluated_at: str
    blocklist_entries: tuple[BlocklistEntryToolOutput, ...]
    exception_entries: tuple[ExceptionEntryToolOutput, ...]


READ_TOOL_NAMES = (
    "get_validation_request",
    "validate_message_sender",
    "get_customer_security_lists",
)


def create_read_server(
    session_factory: sessionmaker[Session],
) -> MCPServer:
    """Create a read-only MCP server bound to a session factory."""
    server: MCPServer[None] = MCPServer(
        "secure-ioc-agent-read",
        instructions=(
            "Read validation requests, verify declared customer "
            "message senders, and inspect active customer security "
            "lists. This server exposes no write operations."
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
        validated_request_id = _require_non_blank_text(
            request_id,
            field_name="request_id",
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
        validated_request_id = _require_non_blank_text(
            request_id,
            field_name="request_id",
        )
        validated_sender = _require_non_blank_text(
            sender,
            field_name="sender",
        )
        parsed_received_at = _parse_iso_datetime(
            received_at,
            field_name="received_at",
        )

        with session_factory() as session:
            result = validate_message_sender(
                session=session,
                request_id=validated_request_id,
                sender=validated_sender,
                received_at=parsed_received_at,
            )

        return _to_sender_tool_output(result)

    @server.tool(
        name="get_customer_security_lists",
        title="Get customer security lists",
    )
    def get_customer_security_lists_tool(
        customer_id: str,
        at_time: str,
    ) -> CustomerSecurityListsToolOutput:
        """Return active blocklist and exception entries for one customer."""
        validated_customer_id = _require_non_blank_text(
            customer_id,
            field_name="customer_id",
        )
        parsed_at_time = _parse_iso_datetime(
            at_time,
            field_name="at_time",
        )

        with session_factory() as session:
            result = get_customer_security_lists(
                session=session,
                customer_id=validated_customer_id,
                at_time=parsed_at_time,
            )

        return _to_security_lists_tool_output(
            result=result,
            evaluated_at=parsed_at_time,
        )

    return server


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


def _to_security_lists_tool_output(
    result: CustomerSecurityLists,
    evaluated_at: datetime,
) -> CustomerSecurityListsToolOutput:
    """Convert active customer lists to structured MCP output."""
    return CustomerSecurityListsToolOutput(
        customer_id=result.customer_id,
        customer_found=result.customer_found,
        evaluated_at=evaluated_at.isoformat(),
        blocklist_entries=tuple(
            BlocklistEntryToolOutput(
                entry_id=item.entry_id,
                indicator_id=item.indicator_id,
                indicator_type=item.indicator_type.value,
                normalized_value=item.normalized_value,
                source_request_id=item.source_request_id,
                created_at=item.created_at.isoformat(),
            )
            for item in result.blocklist_entries
        ),
        exception_entries=tuple(
            ExceptionEntryToolOutput(
                entry_id=item.entry_id,
                indicator_id=item.indicator_id,
                indicator_type=item.indicator_type.value,
                normalized_value=item.normalized_value,
                reason=item.reason,
                valid_from=item.valid_from.isoformat(),
                valid_until=(
                    item.valid_until.isoformat()
                    if item.valid_until is not None
                    else None
                ),
                source_request_id=item.source_request_id,
            )
            for item in result.exception_entries
        ),
    )