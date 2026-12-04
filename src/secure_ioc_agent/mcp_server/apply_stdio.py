"""Stdio entrypoint for the approved-plan application MCP server."""

from mcp.server import MCPServer

from secure_ioc_agent.backend.database import create_session_factory
from secure_ioc_agent.backend.schema import create_schema_engine
from secure_ioc_agent.mcp_server.apply_server import create_apply_server
from secure_ioc_agent.mcp_server.stdio_support import parse_database_arguments


def create_apply_stdio_server(
    database_path: object,
) -> MCPServer:
    """Create the apply server for one local SQLite database."""
    engine = create_schema_engine(database_path)

    return create_apply_server(create_session_factory(engine))


def main() -> None:
    """Run the application server using the default stdio transport."""
    arguments = parse_database_arguments(
        "Run the approved-plan application MCP server over stdio."
    )
    server = create_apply_stdio_server(arguments.database)
    server.run()


if __name__ == "__main__":
    main()
