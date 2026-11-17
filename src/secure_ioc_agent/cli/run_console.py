"""Start one of the two local web consoles.

Each invocation starts a single console in its own process: the analyst
console and the operator console never share a process or a port.
"""

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

import uvicorn
from fastapi import FastAPI

from secure_ioc_agent.audit.console_audit import (
    ANALYST_CONSOLE_AUDIT_FILE,
    ANALYST_CONSOLE_RUN_ID,
    OPERATOR_CONSOLE_AUDIT_FILE,
    OPERATOR_CONSOLE_RUN_ID,
    ConsoleAuditLog,
)
from secure_ioc_agent.backend.database import (
    create_readonly_sqlite_engine,
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.operator_accounts import (
    ConsoleKind,
    create_auth_schema,
)
from secure_ioc_agent.mcp_server.read_stdio import build_database_url
from secure_ioc_agent.web.analyst_app import create_analyst_app
from secure_ioc_agent.web.operator_app import create_operator_app
from secure_ioc_agent.web.settings import (
    DEFAULT_PORTS,
    LOOPBACK_HOST,
    ConsoleSettings,
    ConsoleSettingsError,
)

_CONSOLE_CHOICES: dict[str, ConsoleKind] = {
    "analyst": ConsoleKind.ANALYST,
    "operator": ConsoleKind.OPERATOR,
}
_AUDIT_FILE_NAMES: dict[ConsoleKind, str] = {
    ConsoleKind.ANALYST: ANALYST_CONSOLE_AUDIT_FILE,
    ConsoleKind.OPERATOR: OPERATOR_CONSOLE_AUDIT_FILE,
}
_AUDIT_RUN_IDS: dict[ConsoleKind, str] = {
    ConsoleKind.ANALYST: ANALYST_CONSOLE_RUN_ID,
    ConsoleKind.OPERATOR: OPERATOR_CONSOLE_RUN_ID,
}


def build_console_app(
    kind: ConsoleKind,
    database: str,
    auth_database: str,
    log_directory: str,
    port: int,
    host: str = LOOPBACK_HOST,
    operator_port: int = DEFAULT_PORTS[ConsoleKind.OPERATOR],
    analyst_port: int = DEFAULT_PORTS[ConsoleKind.ANALYST],
) -> tuple[FastAPI, ConsoleSettings]:
    """Validate the settings and create the application of one console.

    The analyst console opens the IOC database read-only; the operator
    console opens it for writing, only to record approvals. Accounts and
    sessions live in the separate authentication database. Neither
    console creates the IOC database or its schema.
    """
    settings = ConsoleSettings(kind=kind, port=port, host=host)
    ConsoleSettings(kind=ConsoleKind.OPERATOR, port=operator_port)
    ConsoleSettings(kind=ConsoleKind.ANALYST, port=analyst_port)
    log_path = Path(log_directory).expanduser().resolve()

    if not log_path.is_dir():
        raise ConsoleSettingsError(
            "Log directory does not exist"
        )

    if kind is ConsoleKind.ANALYST:
        data_engine = create_readonly_sqlite_engine(database)
    else:
        database_url = build_database_url(database)

        if not Path(database.strip()).expanduser().resolve().is_file():
            raise ConsoleSettingsError("Database file does not exist")

        data_engine = create_sqlite_engine(database_url)

    data_session_factory = create_session_factory(data_engine)

    auth_engine = create_sqlite_engine(build_database_url(auth_database))
    create_auth_schema(auth_engine)
    auth_session_factory = create_session_factory(auth_engine)
    audit_log = ConsoleAuditLog(
        log_path / _AUDIT_FILE_NAMES[kind],
        run_id=_AUDIT_RUN_IDS[kind],
    )

    if kind is ConsoleKind.ANALYST:
        return (
            create_analyst_app(
                settings=settings,
                auth_session_factory=auth_session_factory,
                data_session_factory=data_session_factory,
                log_directory=log_path,
                audit_log=audit_log,
                operator_port=operator_port,
            ),
            settings,
        )

    return (
        create_operator_app(
            settings=settings,
            auth_session_factory=auth_session_factory,
            data_session_factory=data_session_factory,
            audit_log=audit_log,
            analyst_port=analyst_port,
            agent_database=database,
            agent_log_directory=log_directory,
        ),
        settings,
    )


def parse_arguments(
    argv: Sequence[str] | None = None,
) -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Start one local Secure IOC web console.",
    )
    parser.add_argument(
        "console",
        choices=sorted(_CONSOLE_CHOICES),
        help="Console to start: analyst (read-only) or operator.",
    )
    parser.add_argument(
        "--database",
        required=True,
        help="Path to the SQLite IOC database file.",
    )
    parser.add_argument(
        "--operator-port",
        type=int,
        default=DEFAULT_PORTS[ConsoleKind.OPERATOR],
        help="Port of the operator console, linked from the analyst one.",
    )
    parser.add_argument(
        "--analyst-port",
        type=int,
        default=DEFAULT_PORTS[ConsoleKind.ANALYST],
        help="Port of the analyst console, linked from the operator one.",
    )
    parser.add_argument(
        "--auth-database",
        required=True,
        help="Path to the SQLite authentication database file.",
    )
    parser.add_argument(
        "--log-dir",
        required=True,
        help="Existing directory of the JSONL audit files.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Listening port (default: 8801 analyst, 8802 operator).",
    )
    parser.add_argument(
        "--host",
        default=LOOPBACK_HOST,
        help="Listening address; only 127.0.0.1 is accepted.",
    )

    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> None:
    """Start the selected console on the loopback interface."""
    arguments = parse_arguments(argv)
    kind = _CONSOLE_CHOICES[arguments.console]

    try:
        app, settings = build_console_app(
            kind=kind,
            database=arguments.database,
            operator_port=arguments.operator_port,
            analyst_port=arguments.analyst_port,
            auth_database=arguments.auth_database,
            log_directory=arguments.log_dir,
            port=(
                arguments.port
                if arguments.port is not None
                else DEFAULT_PORTS[kind]
            ),
            host=arguments.host,
        )
    except (ConsoleSettingsError, TypeError, ValueError) as exc:
        print(
            f"Errore: {exc}",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc

    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        proxy_headers=False,
        server_header=False,
        log_level="info",
    )


if __name__ == "__main__":
    main()
