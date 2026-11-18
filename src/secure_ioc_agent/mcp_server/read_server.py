"""Read-only MCP server for the secure IOC workflow."""

from datetime import datetime

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.backend.message_correlation import (
    MessageCorrelationError,
    MessageCorrelationResult,
    correlate_message_indicators,
)
from secure_ioc_agent.backend.repositories import (
    ValidationRequestDetails,
    get_validation_request,
)
from secure_ioc_agent.backend.security_list_repository import (
    CustomerSecurityLists,
    get_customer_security_lists,
)
from secure_ioc_agent.backend.sender_validation import (
    MessageSenderValidationError,
    StoredMessageSenderValidation,
    validate_stored_message_sender,
)
from secure_ioc_agent.ingestion.indicator import Indicator
from secure_ioc_agent.mcp_server.clock import Clock, read_clock, system_clock
from secure_ioc_agent.mcp_server.decision_validation_tool import (
    register_decision_validation_tool,
)
from secure_ioc_agent.mcp_server.input_limits import (
    require_lookup_text,
)
from secure_ioc_agent.mcp_server.strict_arguments import (
    forbid_extra_tool_arguments,
)


class IndicatorToolOutput(BaseModel):
    """Structured IOC exposed by the validation-request tool."""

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

    message_id: str
    request_id: str
    received_at: str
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
    """Structured active exception entry exposed through MCP.

    The stored motivation is not included: it quotes the customer's
    message, and the model never reads message text.
    """

    model_config = ConfigDict(frozen=True)

    entry_id: str
    indicator_id: str
    indicator_type: str
    normalized_value: str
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


class CorrelatedIndicatorToolOutput(BaseModel):
    """Structured IOC produced by message correlation."""

    model_config = ConfigDict(frozen=True)

    indicator_type: str
    normalized_value: str


class CustomerIntentToolOutput(BaseModel):
    """Label of what the customer asks for one IOC.

    Only the label computed by the server is exposed: the model never
    reads the customer's words.
    """

    model_config = ConfigDict(frozen=True)

    indicator_type: str
    normalized_value: str
    intent: str


class MessageCorrelationToolOutput(BaseModel):
    """Structured deterministic IOC-correlation result."""

    model_config = ConfigDict(frozen=True)

    message_id: str
    request_id: str
    extracted_indicators: tuple[
        CorrelatedIndicatorToolOutput,
        ...,
    ]
    matched_indicators: tuple[
        CorrelatedIndicatorToolOutput,
        ...,
    ]
    missing_indicators: tuple[
        CorrelatedIndicatorToolOutput,
        ...,
    ]
    unexpected_indicators: tuple[
        CorrelatedIndicatorToolOutput,
        ...,
    ]
    customer_intents: tuple[CustomerIntentToolOutput, ...]
    message_suspicious: bool


READ_TOOL_NAMES = (
    "get_validation_request",
    "validate_message_sender",
    "get_customer_security_lists",
    "correlate_message_indicators",
    "validate_indicator_decisions",
)


def create_read_server(
    session_factory: sessionmaker[Session],
    server: MCPServer[None] | None = None,
    clock: Clock = system_clock,
) -> MCPServer:
    """Create or extend an MCP server with read and validation tools.

    Every evaluation instant comes from the server clock, never from the
    caller.
    """
    if server is None:
        server = MCPServer(
            "secure-ioc-agent-read",
            instructions=(
                "Read validation requests, verify declared customer "
                "message senders, inspect active customer security "
                "lists, correlate received-message indicators, and "
                "validate structured IOC decisions. This server does "
                "not create plans, approve operations, or modify "
                "security lists."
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
        message_id: str,
    ) -> SenderValidationToolOutput:
        """Validate the stored sender of one received message."""
        validated_message_id = _require_non_blank_text(
            message_id,
            field_name="message_id",
        )

        try:
            with session_factory() as session:
                validation = validate_stored_message_sender(
                    session=session,
                    message_id=validated_message_id,
                )
        except MessageSenderValidationError as exc:
            raise ToolError(str(exc)) from exc

        return _to_sender_tool_output(validation)

    @server.tool(
        name="get_customer_security_lists",
        title="Get customer security lists",
    )
    def get_customer_security_lists_tool(
        customer_id: str,
    ) -> CustomerSecurityListsToolOutput:
        """Return blocklist and exception entries active now for one customer."""
        validated_customer_id = _require_non_blank_text(
            customer_id,
            field_name="customer_id",
        )
        parsed_at_time = read_clock(clock)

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

    @server.tool(
        name="correlate_message_indicators",
        title="Correlate message indicators",
    )
    def correlate_message_indicators_tool(
        message_id: str,
    ) -> MessageCorrelationToolOutput:
        """Compare received-message IOCs with the original request.

        Each IOC also gets the label of what the customer asks for it;
        the customer's text is never returned.
        """
        validated_message_id = _require_non_blank_text(
            message_id,
            field_name="message_id",
        )

        try:
            with session_factory() as session:
                result = correlate_message_indicators(
                    session=session,
                    message_id=validated_message_id,
                )
        except MessageCorrelationError as exc:
            raise ToolError(str(exc)) from exc

        return _to_correlation_tool_output(result)

    register_decision_validation_tool(
        server=server,
        session_factory=session_factory,
        clock=clock,
    )
    forbid_extra_tool_arguments(server)

    return server


def _require_non_blank_text(
    raw_value: str,
    field_name: str,
) -> str:
    """Return stripped, printable and bounded MCP input."""
    return require_lookup_text(
        raw_value,
        field_name=field_name,
    )

def _indicator_value(indicator: Indicator) -> str:
    """Return a validated string value from a domain indicator."""
    if not isinstance(indicator.value, str):
        raise ToolError(
            "Correlated indicator value must be a string"
        )

    return indicator.value


def _to_correlated_indicator_output(
    indicator: Indicator,
) -> CorrelatedIndicatorToolOutput:
    """Convert a domain indicator to MCP structured output."""
    return CorrelatedIndicatorToolOutput(
        indicator_type=indicator.indicator_type.value,
        normalized_value=_indicator_value(indicator),
    )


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
    validation: StoredMessageSenderValidation,
) -> SenderValidationToolOutput:
    """Convert sender validation to structured MCP output."""
    result = validation.result

    return SenderValidationToolOutput(
        message_id=validation.message_id,
        request_id=validation.request_id,
        received_at=validation.received_at.isoformat(),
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


def _to_correlation_tool_output(
    result: MessageCorrelationResult,
) -> MessageCorrelationToolOutput:
    """Convert deterministic IOC correlation to MCP output."""
    return MessageCorrelationToolOutput(
        message_id=result.message_id,
        request_id=result.request_id,
        extracted_indicators=tuple(
            _to_correlated_indicator_output(indicator)
            for indicator in result.extracted_indicators
        ),
        matched_indicators=tuple(
            _to_correlated_indicator_output(indicator)
            for indicator in result.matched_indicators
        ),
        missing_indicators=tuple(
            _to_correlated_indicator_output(indicator)
            for indicator in result.missing_indicators
        ),
        unexpected_indicators=tuple(
            _to_correlated_indicator_output(indicator)
            for indicator in result.unexpected_indicators
        ),
        customer_intents=tuple(
            CustomerIntentToolOutput(
                indicator_type=indicator.indicator_type.value,
                normalized_value=_indicator_value(indicator),
                intent=intent.value,
            )
            for indicator, intent in result.customer_intents
        ),
        message_suspicious=result.message_suspicious,
    )