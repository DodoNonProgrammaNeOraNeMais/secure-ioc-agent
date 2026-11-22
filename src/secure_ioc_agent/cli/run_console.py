"""Start one of the local web consoles.

Each invocation starts a single console in its own process: the analyst
console, the operator console and the demonstration simulator never
share a process or a port. The simulator is a demonstration tool outside
the system and starts only with --demo.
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
    SIMULATOR_CONSOLE_AUDIT_FILE,
    SIMULATOR_CONSOLE_RUN_ID,
    ConsoleAuditLog,
)
from secure_ioc_agent.backend.database import (
    create_readonly_sqlite_engine,
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.demo_marker import (
    demo_database_id,
    is_demo_database,
)
from secure_ioc_agent.backend.operator_accounts import (
    ConsoleKind,
    create_auth_schema,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.mcp_server.read_stdio import build_database_url
from secure_ioc_agent.web.agent_command import AgentCommandStyle
from secure_ioc_agent.web.analyst_app import create_analyst_app
from secure_ioc_agent.web.operator_app import create_operator_app
from secure_ioc_agent.web.settings import (
    DEFAULT_PORTS,
    LOOPBACK_HOST,
    ConsoleSettings,
    ConsoleSettingsError,
)
from secure_ioc_agent.web.user_messages import user_message

_CONSOLE_CHOICES: dict[str, ConsoleKind] = {
    "analyst": ConsoleKind.ANALYST,
    "operator": ConsoleKind.OPERATOR,
    "simulator": ConsoleKind.SIMULATOR,
}
_AUDIT_FILE_NAMES: dict[ConsoleKind, str] = {
    ConsoleKind.ANALYST: ANALYST_CONSOLE_AUDIT_FILE,
    ConsoleKind.OPERATOR: OPERATOR_CONSOLE_AUDIT_FILE,
    ConsoleKind.SIMULATOR: SIMULATOR_CONSOLE_AUDIT_FILE,
}
_AUDIT_RUN_IDS: dict[ConsoleKind, str] = {
    ConsoleKind.ANALYST: ANALYST_CONSOLE_RUN_ID,
    ConsoleKind.OPERATOR: OPERATOR_CONSOLE_RUN_ID,
    ConsoleKind.SIMULATOR: SIMULATOR_CONSOLE_RUN_ID,
}
DEFAULT_MAIL_DIR = str(Path("data") / "mail")
DEMO_REQUIRED_MESSAGE = (
    "il simulatore è uno strumento dimostrativo fuori dal sistema: "
    "avviarlo esplicitamente con --demo"
)
AGENT_COMMAND_OPERATOR_ONLY_MESSAGE = (
    "--agent-command vale solo per la console operatore"
)
AGENT_COMMAND_CHOICE_MESSAGE = "--agent-command accetta powershell o docker"
DEMO_DATABASE_REQUIRED_MESSAGE = (
    "il simulatore parte solo su un database dimostrativo creato con "
    "seed_console_demo: il database indicato non ha il marcatore "
    "dimostrativo"
)
DEMO_DATABASE_ID_REQUIRED_MESSAGE = (
    "il database dimostrativo è stato creato con una versione precedente "
    "e non ha l'identificativo che lega la casella della posta al "
    "database: crearne uno nuovo con seed_console_demo"
)


def build_console_app(
    kind: ConsoleKind,
    database: str,
    auth_database: str,
    log_directory: str,
    port: int,
    host: str = LOOPBACK_HOST,
    operator_port: int = DEFAULT_PORTS[ConsoleKind.OPERATOR],
    analyst_port: int = DEFAULT_PORTS[ConsoleKind.ANALYST],
    demo: bool = False,
    mail_directory: str = DEFAULT_MAIL_DIR,
    qwen_model: str | None = None,
    ministral_model: str | None = None,
    agent_command: str | None = None,
) -> tuple[FastAPI, ConsoleSettings]:
    """Validate the settings and create the application of one console.

    The analyst console opens the IOC database read-only; the operator
    console opens it for writing, only to record approvals; the demo
    simulator opens it for writing, to create requests and deliver
    replies. Accounts and sessions live in the separate authentication
    database. No console creates the IOC database or its schema.
    """
    if kind is ConsoleKind.SIMULATOR and not demo:
        raise ConsoleSettingsError(DEMO_REQUIRED_MESSAGE)

    if kind is not ConsoleKind.SIMULATOR and demo:
        raise ConsoleSettingsError("--demo vale solo per il simulatore")

    command_style = _agent_command_style(kind, agent_command)
    settings = ConsoleSettings(kind=kind, port=port, host=host)
    ConsoleSettings(kind=ConsoleKind.OPERATOR, port=operator_port)
    ConsoleSettings(kind=ConsoleKind.ANALYST, port=analyst_port)
    log_path = Path(log_directory).expanduser().resolve()

    if not log_path.is_dir():
        raise ConsoleSettingsError(
            "Log directory does not exist"
        )

    database_id: str | None = None

    if kind is ConsoleKind.ANALYST:
        data_engine = create_readonly_sqlite_engine(database)
    else:
        database_url = build_database_url(database)

        if not Path(database.strip()).expanduser().resolve().is_file():
            raise ConsoleSettingsError("Database file does not exist")

        data_engine = create_sqlite_engine(database_url)

        if kind is ConsoleKind.SIMULATOR and not is_demo_database(data_engine):
            data_engine.dispose()
            raise ConsoleSettingsError(DEMO_DATABASE_REQUIRED_MESSAGE)

        database_id = (
            demo_database_id(data_engine)
            if kind is ConsoleKind.SIMULATOR
            else None
        )

        if kind is ConsoleKind.SIMULATOR and database_id is None:
            data_engine.dispose()
            raise ConsoleSettingsError(DEMO_DATABASE_ID_REQUIRED_MESSAGE)

        if kind is ConsoleKind.SIMULATOR:
            # The simulator stores the request emails: on a demo database
            # created by an earlier version their table is added here.
            # Only missing tables are created, no row is changed.
            create_database_schema(data_engine)

    data_session_factory = create_session_factory(data_engine)

    auth_engine = create_sqlite_engine(build_database_url(auth_database))
    create_auth_schema(auth_engine)
    auth_session_factory = create_session_factory(auth_engine)
    audit_log = ConsoleAuditLog(
        log_path / _AUDIT_FILE_NAMES[kind],
        run_id=_AUDIT_RUN_IDS[kind],
    )

    if kind is ConsoleKind.SIMULATOR:
        # Imported here: the system consoles never load the demo package.
        from secure_ioc_agent.demo.customer_simulator import (
            configured_models,
            environment_provider_factory,
        )
        from secure_ioc_agent.demo.mailbox import open_database_mailbox
        from secure_ioc_agent.demo.simulator_app import (
            create_simulator_app,
        )

        if database_id is None:
            raise ConsoleSettingsError(DEMO_DATABASE_ID_REQUIRED_MESSAGE)

        return (
            create_simulator_app(
                settings=settings,
                auth_session_factory=auth_session_factory,
                data_session_factory=data_session_factory,
                # --mail-dir is the root: each database has its own folder.
                mailbox=open_database_mailbox(mail_directory, database_id),
                audit_log=audit_log,
                models=configured_models(qwen_model, ministral_model),
                provider_factory=environment_provider_factory,
                analyst_port=analyst_port,
            ),
            settings,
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
            agent_command_style=command_style,
        ),
        settings,
    )


def _agent_command_style(
    kind: ConsoleKind,
    agent_command: str | None,
) -> AgentCommandStyle:
    """Return the style of the agent command shown after an approval."""
    if agent_command is None:
        return AgentCommandStyle.POWERSHELL

    if kind is not ConsoleKind.OPERATOR:
        raise ConsoleSettingsError(AGENT_COMMAND_OPERATOR_ONLY_MESSAGE)

    try:
        return AgentCommandStyle(agent_command)
    except ValueError as exc:
        raise ConsoleSettingsError(AGENT_COMMAND_CHOICE_MESSAGE) from exc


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
        help=(
            "Console to start: analyst (read-only), operator, or simulator "
            "(demonstration tool outside the system, requires --demo)."
        ),
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Required to start the simulator; refused for the others.",
    )
    parser.add_argument(
        "--mail-dir",
        default=DEFAULT_MAIL_DIR,
        help="Simulator only: root folder of the simulated mailboxes, "
        "default data/mail. Each demo database uses its own subfolder "
        "(outbox/ and inbox/), named after the database identifier.",
    )
    parser.add_argument(
        "--qwen-model",
        default=None,
        help="Simulator only: model ID of the Qwen3.5-9B entry.",
    )
    parser.add_argument(
        "--ministral-model",
        default=None,
        help="Simulator only: model ID of the Ministral-3-8B entry.",
    )
    parser.add_argument(
        "--agent-command",
        choices=[style.value for style in AgentCommandStyle],
        default=None,
        help="Operator only: terminal of the agent command shown after an "
        "approval, powershell (default, run_agent on the host) or docker "
        "(docker compose run console-agent).",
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
        help=(
            "Listening port (default: 8801 analyst, 8802 operator, "
            "8803 simulator)."
        ),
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
            demo=arguments.demo,
            mail_directory=arguments.mail_dir,
            qwen_model=arguments.qwen_model,
            ministral_model=arguments.ministral_model,
            agent_command=arguments.agent_command,
        )
    except (ConsoleSettingsError, TypeError, ValueError) as exc:
        print(
            f"Errore: {user_message(exc)}",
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
