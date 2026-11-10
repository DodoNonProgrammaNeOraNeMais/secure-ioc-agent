"""Factory for the three segregated MCP servers of the Secure IOC workflow."""

from dataclasses import dataclass

from mcp.server import MCPServer
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.mcp_server.apply_server import (
    APPLY_TOOL_NAMES,
    create_apply_server,
)
from secure_ioc_agent.mcp_server.clock import Clock, system_clock
from secure_ioc_agent.mcp_server.plan_server import (
    PLAN_TOOL_NAMES,
    create_plan_server,
)
from secure_ioc_agent.mcp_server.read_server import (
    READ_TOOL_NAMES,
    create_read_server,
)

SEGREGATED_TOOL_NAMES = (
    *READ_TOOL_NAMES,
    *PLAN_TOOL_NAMES,
    *APPLY_TOOL_NAMES,
)


@dataclass(frozen=True, slots=True)
class SegregatedMcpServers:
    """Read, plan and apply servers, each with its own tool surface."""

    read: MCPServer
    plan: MCPServer
    apply: MCPServer

    def tool_routes(self) -> dict[str, MCPServer]:
        """Return the only server allowed to execute each tool name."""
        routes: dict[str, MCPServer] = {}

        for names, server in (
            (READ_TOOL_NAMES, self.read),
            (PLAN_TOOL_NAMES, self.plan),
            (APPLY_TOOL_NAMES, self.apply),
        ):
            for name in names:
                if name in routes:
                    raise ValueError(
                        f"Tool is exposed by more than one server: {name}"
                    )

                routes[name] = server

        return routes


def create_segregated_servers(
    read_session_factory: sessionmaker[Session],
    plan_session_factory: sessionmaker[Session] | None = None,
    apply_session_factory: sessionmaker[Session] | None = None,
    clock: Clock = system_clock,
) -> SegregatedMcpServers:
    """Create the three least-privilege MCP servers.

    Separate session factories allow, for example, a read-only database
    connection for the read server. When omitted, the read factory is used.
    """
    return SegregatedMcpServers(
        read=create_read_server(read_session_factory, clock=clock),
        plan=create_plan_server(
            plan_session_factory or read_session_factory,
            clock=clock,
        ),
        apply=create_apply_server(
            apply_session_factory or read_session_factory,
            clock=clock,
        ),
    )
