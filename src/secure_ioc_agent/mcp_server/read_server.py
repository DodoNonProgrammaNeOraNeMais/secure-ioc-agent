"""Read-only MCP server for validation-request retrieval."""

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.backend.repositories import (
    ValidationRequestDetails,
    get_validation_request,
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


def create_read_server(
    session_factory: sessionmaker[Session],
) -> MCPServer[None]:
    """Create a read-only MCP server bound to a session factory."""
    server: MCPServer[None] = MCPServer(
        "secure-ioc-agent-read",
        instructions=(
            "Read validation requests and their originally proposed "
            "indicators. This server exposes no write operations."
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

        return _to_tool_output(details)

    return server


def _to_tool_output(
    details: ValidationRequestDetails,
) -> ValidationRequestToolOutput:
    """Convert an immutable repository DTO to MCP output."""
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