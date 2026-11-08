"""Stdio entrypoint for the read-only MCP server."""

import argparse
from pathlib import Path

from mcp.server import MCPServer

from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.mcp_server.read_server import create_read_server


def build_database_url(database_path: object) -> str:
    """Return a SQLite URL for an existing or new local database file."""
    if not isinstance(database_path, str):
        raise TypeError("Database path must be a string")

    normalized_path = database_path.strip()

    if not normalized_path:
        raise ValueError("Database path cannot be blank")

    path = Path(normalized_path).expanduser().resolve()

    if path.suffix.lower() not in {
        ".db",
        ".sqlite",
        ".sqlite3",
    }:
        raise ValueError(
            "Database file must use .db, .sqlite, or .sqlite3"
        )

    return f"sqlite+pysqlite:///{path.as_posix()}"


def create_stdio_server(
    database_path: object,
) -> MCPServer[None]:
    """Create the read-only MCP server for one local SQLite database."""
    database_url = build_database_url(database_path)
    engine = create_sqlite_engine(database_url)
    create_database_schema(engine)
    session_factory = create_session_factory(engine)

    return create_read_server(session_factory)


def parse_arguments() -> argparse.Namespace:
    """Parse command-line arguments without starting the server."""
    parser = argparse.ArgumentParser(
        description="Run the read-only Secure IOC MCP server over stdio."
    )
    parser.add_argument(
        "--database",
        required=True,
        help="Path to the local SQLite database file.",
    )

    return parser.parse_args()


def main() -> None:
    """Run the MCP server using the default stdio transport."""
    arguments = parse_arguments()
    server = create_stdio_server(arguments.database)
    server.run()


if __name__ == "__main__":
    main()