"""Stdio entrypoint for the decision-plan MCP server."""

from mcp.server import MCPServer

from secure_ioc_agent.backend.database import create_session_factory
from secure_ioc_agent.backend.schema import create_schema_engine
from secure_ioc_agent.mcp_server.plan_server import create_plan_server
from secure_ioc_agent.mcp_server.stdio_support import parse_database_arguments


def create_plan_stdio_server(
    database_path: object,
) -> MCPServer:
    """Create the plan MCP server for one local SQLite database."""
    engine = create_schema_engine(database_path)

    return create_plan_server(create_session_factory(engine))


def main() -> None:
    """Run the plan MCP server using the default stdio transport."""
    arguments = parse_database_arguments(
        "Run the Secure IOC decision-plan MCP server over stdio."
    )
    server = create_plan_stdio_server(arguments.database)
    server.run()


if __name__ == "__main__":
    main()
