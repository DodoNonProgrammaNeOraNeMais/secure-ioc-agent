"""ToolExecutor that routes each tool to its own segregated MCP server."""

from collections.abc import Iterable, Mapping

from mcp.server import MCPServer

from secure_ioc_agent.audit.models import JsonValue
from secure_ioc_agent.harness.mcp_executor import (
    InProcessMcpToolExecutor,
)
from secure_ioc_agent.harness.tool_dispatcher import (
    ToolExecutionResult,
    ToolExecutor,
)


class RoutingMcpToolExecutor:
    """Execute every tool only on the server that owns it."""

    def __init__(
        self,
        routes: Mapping[str, ToolExecutor],
    ) -> None:
        if not routes:
            raise ValueError(
                "At least one tool route is required"
            )

        for tool_name in routes:
            if not tool_name or tool_name != tool_name.strip():
                raise ValueError(
                    "Routed tool names must be non-blank "
                    "without surrounding whitespace"
                )

        self._routes = dict(routes)

    @property
    def tool_names(self) -> frozenset[str]:
        """Return the names of all routed tools."""
        return frozenset(self._routes)

    def execute(
        self,
        tool_name: str,
        arguments: dict[str, JsonValue],
    ) -> ToolExecutionResult:
        """Forward one call to its owning server or reject it."""
        executor = self._routes.get(tool_name)

        if executor is None:
            return ToolExecutionResult(
                success=False,
                content=f"Tool is not routed to any MCP server: {tool_name}",
                structured_content=None,
                duration_ms=0,
                error_type="ToolNotRoutedError",
            )

        return executor.execute(
            tool_name=tool_name,
            arguments=arguments,
        )


def create_routing_executor(
    server_routes: Mapping[str, MCPServer],
) -> RoutingMcpToolExecutor:
    """Create one in-process executor per server and route tools to it."""
    executors: dict[int, InProcessMcpToolExecutor] = {}
    routes: dict[str, ToolExecutor] = {}

    for tool_name, server in server_routes.items():
        executor = executors.get(id(server))

        if executor is None:
            executor = InProcessMcpToolExecutor(server)
            executors[id(server)] = executor

        routes[tool_name] = executor

    return RoutingMcpToolExecutor(routes)


def require_matching_inventory(
    inventory_names: Iterable[str],
    routed_names: Iterable[str],
) -> None:
    """Fail fast when the model inventory and the servers diverge."""
    inventory = frozenset(inventory_names)
    routed = frozenset(routed_names)

    if inventory != routed:
        missing = sorted(inventory - routed)
        unexpected = sorted(routed - inventory)
        raise ValueError(
            "Tool inventory does not match MCP servers: "
            f"not routed={missing}, not in inventory={unexpected}"
        )
