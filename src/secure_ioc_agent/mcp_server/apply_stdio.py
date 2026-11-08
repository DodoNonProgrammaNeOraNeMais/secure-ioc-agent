"""Stdio entrypoint for the approved-plan application MCP server."""

import argparse

from mcp.server import MCPServer

from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.mcp_server.apply_server import create_apply_server
from secure_ioc_agent.mcp_server.read_stdio import build_database_url


def create_apply_stdio_server(
    database_path: object,
) -> MCPServer:
    """Create the apply server for one local SQLite database."""
    database_url = build_database_url(database_path)
    engine = create_sqlite_engine(database_url)
    create_database_schema(engine)
    session_factory = create_session_factory(engine)

    return create_apply_server(session_factory)


def parse_arguments() -> argparse.Namespace:
    """Parse command-line arguments without starting the server."""
    parser = argparse.ArgumentParser(
        description=(
            "Run the approved-plan application MCP server over stdio."
        )
    )
    parser.add_argument(
        "--database",
        required=True,
        help="Path to the local SQLite database file.",
    )

    return parser.parse_args()


def main() -> None:
    """Run the application server using the default stdio transport."""
    arguments = parse_arguments()
    server = create_apply_stdio_server(arguments.database)
    server.run()


if __name__ == "__main__":
    main()