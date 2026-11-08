"""Unified MCP server containing all non-approval workflow tools."""

from mcp.server import MCPServer
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.mcp_server.apply_server import (
    APPLY_TOOL_NAMES,
    create_apply_server,
)
from secure_ioc_agent.mcp_server.plan_server import (
    PLAN_TOOL_NAMES,
    create_plan_server,
)
from secure_ioc_agent.mcp_server.read_server import (
    READ_TOOL_NAMES,
    create_read_server,
)

UNIFIED_TOOL_NAMES = (
    *READ_TOOL_NAMES,
    *PLAN_TOOL_NAMES,
    *APPLY_TOOL_NAMES,
)


def create_unified_server(
    session_factory: sessionmaker[Session],
) -> MCPServer:
    """Create one MCP server containing the full controlled workflow."""
    server: MCPServer[None] = MCPServer(
        "secure-ioc-agent",
        instructions=(
            "Read and validate Secure IOC workflow data, create "
            "immutable decision plans, and apply only plans that were "
            "already approved through the separate human-operated "
            "CLI. This server cannot create or alter human approvals."
        ),
    )

    create_read_server(
        session_factory=session_factory,
        server=server,
    )
    create_plan_server(
        session_factory=session_factory,
        server=server,
    )
    create_apply_server(
        session_factory=session_factory,
        server=server,
    )

    return server