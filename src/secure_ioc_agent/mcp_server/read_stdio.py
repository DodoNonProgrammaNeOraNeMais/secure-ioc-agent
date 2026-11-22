"""Stdio entrypoint for the read-only MCP server.

The server opens the database read-only (SQLite ``mode=ro`` and
``query_only``) and never creates tables: at start-up it only checks that
the tables its tools read exist, and stops with a clear message when one
is missing. The schema is created by the seed commands and by the
components that write (agent, plan and apply servers, approve_plan,
setup), so the server also works when the volume is mounted read-only.
"""

import argparse
import sys
from pathlib import Path

from mcp.server import MCPServer
from sqlalchemy import Engine

from secure_ioc_agent.backend.database import (
    create_readonly_sqlite_engine,
    create_session_factory,
)
from secure_ioc_agent.backend.schema import (
    READ_SERVER_TABLES,
    DatabaseSchemaError,
    require_tables,
)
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


def open_read_engine(database_path: object) -> Engine:
    """Open an existing database file read-only; never create it."""
    if not isinstance(database_path, str):
        raise TypeError("Database path must be a string")

    # Same path checks as the other entrypoints (blank, suffix).
    build_database_url(database_path)

    return create_readonly_sqlite_engine(database_path)


def create_stdio_server(
    database_path: object,
) -> MCPServer[None]:
    """Create the read-only MCP server for one local SQLite database."""
    engine = open_read_engine(database_path)

    try:
        require_tables(engine, READ_SERVER_TABLES)
    except DatabaseSchemaError:
        engine.dispose()
        raise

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

    try:
        server = create_stdio_server(arguments.database)
    except (DatabaseSchemaError, TypeError, ValueError) as exc:
        # Imported here: the stdio server loads the web package only to
        # translate a start-up error for the person who launched it.
        from secure_ioc_agent.web.user_messages import user_message

        print(f"Errore: {user_message(exc)}", file=sys.stderr)
        raise SystemExit(1) from exc

    server.run()


if __name__ == "__main__":
    main()