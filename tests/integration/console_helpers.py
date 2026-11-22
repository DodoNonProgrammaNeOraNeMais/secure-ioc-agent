"""Shared helpers for the web-console tests."""

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx2
from fastapi import FastAPI
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker
from starlette.testclient import TestClient

from secure_ioc_agent.audit.console_audit import (
    ANALYST_CONSOLE_RUN_ID,
    OPERATOR_CONSOLE_RUN_ID,
    ConsoleAuditLog,
)
from secure_ioc_agent.backend.account_service import create_account
from secure_ioc_agent.backend.database import (
    create_readonly_sqlite_engine,
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.operator_accounts import (
    AccountRole,
    ConsoleKind,
    create_auth_schema,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.web.agent_command import AgentCommandStyle
from secure_ioc_agent.web.analyst_app import create_analyst_app
from secure_ioc_agent.web.operator_app import (
    DEFAULT_AGENT_DATABASE,
    DEFAULT_AGENT_LOG_DIRECTORY,
    create_operator_app,
)
from secure_ioc_agent.web.settings import ConsoleSettings

ANALYST_PORT = 8801
OPERATOR_PORT = 8802
ANALYST_ORIGIN = f"http://127.0.0.1:{ANALYST_PORT}"
OPERATOR_ORIGIN = f"http://127.0.0.1:{OPERATOR_PORT}"
ANALYST_COOKIE = "sia_analyst_session"
OPERATOR_COOKIE = "sia_operator_session"

ANALYST_ID = "AN-MTBIANCO"
OPERATOR_ID = "OP-ROSSI"
# Test-only values, never used outside the temporary databases.
ANALYST_PASSWORD = "analista-prova-0001"
OPERATOR_PASSWORD = "operatore-prova-0001"

START_TIME = datetime(2026, 11, 16, 18, 0, tzinfo=UTC)

_CSRF_PATTERN = re.compile(
    r'name="csrf_token" value="([0-9a-f]{64})"'
)


@dataclass(slots=True)
class FakeClock:
    """Server clock that tests move forward explicitly."""

    now: datetime = START_TIME

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: float) -> None:
        self.now = self.now + timedelta(**kwargs)


@dataclass(slots=True)
class ConsoleEnvironment:
    """Temporary authentication database, audit folder and clock."""

    tmp_path: Path
    auth_engine: Engine
    auth_session_factory: sessionmaker[Session]
    log_directory: Path
    database_path: Path
    data_session_factory: sessionmaker[Session]
    clock: FakeClock = field(default_factory=FakeClock)

    def audit_path(self, kind: ConsoleKind) -> Path:
        name = (
            "console-analyst.jsonl"
            if kind is ConsoleKind.ANALYST
            else "console-operator.jsonl"
        )
        return self.log_directory / name

    def audit_log(self, kind: ConsoleKind) -> ConsoleAuditLog:
        return ConsoleAuditLog(
            self.audit_path(kind),
            run_id=(
                ANALYST_CONSOLE_RUN_ID
                if kind is ConsoleKind.ANALYST
                else OPERATOR_CONSOLE_RUN_ID
            ),
            clock=self.clock,
        )

    def audit_events(self, kind: ConsoleKind) -> list[dict[str, object]]:
        path = self.audit_path(kind)

        if not path.exists():
            return []

        return [
            json.loads(line)
            for line in path.read_text(encoding="ascii").splitlines()
        ]

    def audit_text(self, kind: ConsoleKind) -> str:
        path = self.audit_path(kind)
        return path.read_text(encoding="ascii") if path.exists() else ""

    def add_account(
        self,
        user_id: str,
        role: AccountRole,
        password: str,
    ) -> None:
        with self.auth_session_factory() as session:
            create_account(
                session=session,
                user_id=user_id,
                role=role,
                password=password,
                now=self.clock(),
            )
            session.commit()

    def analyst_app(self) -> FastAPI:
        return create_analyst_app(
            settings=ConsoleSettings(
                kind=ConsoleKind.ANALYST,
                port=ANALYST_PORT,
            ),
            auth_session_factory=self.auth_session_factory,
            data_session_factory=create_session_factory(
                create_readonly_sqlite_engine(str(self.database_path))
            ),
            log_directory=self.log_directory,
            audit_log=self.audit_log(ConsoleKind.ANALYST),
            clock=self.clock,
        )

    def operator_app(
        self,
        agent_command_style: AgentCommandStyle = AgentCommandStyle.POWERSHELL,
        agent_database: str = DEFAULT_AGENT_DATABASE,
        agent_log_directory: str = DEFAULT_AGENT_LOG_DIRECTORY,
    ) -> FastAPI:
        return create_operator_app(
            settings=ConsoleSettings(
                kind=ConsoleKind.OPERATOR,
                port=OPERATOR_PORT,
            ),
            auth_session_factory=self.auth_session_factory,
            data_session_factory=self.data_session_factory,
            audit_log=self.audit_log(ConsoleKind.OPERATOR),
            clock=self.clock,
            agent_database=agent_database,
            agent_log_directory=agent_log_directory,
            agent_command_style=agent_command_style,
        )


def create_console_environment(tmp_path: Path) -> ConsoleEnvironment:
    """Create the authentication database with one account per role."""
    engine = create_sqlite_engine(
        f"sqlite+pysqlite:///{(tmp_path / 'auth.db').as_posix()}"
    )
    create_auth_schema(engine)
    log_directory = tmp_path / "logs"
    log_directory.mkdir()
    database_path = tmp_path / "ioc.db"
    data_engine = create_sqlite_engine(
        f"sqlite+pysqlite:///{database_path.as_posix()}"
    )
    create_database_schema(data_engine)

    environment = ConsoleEnvironment(
        tmp_path=tmp_path,
        auth_engine=engine,
        auth_session_factory=create_session_factory(engine),
        log_directory=log_directory,
        database_path=database_path,
        data_session_factory=create_session_factory(data_engine),
    )
    environment.add_account(
        ANALYST_ID,
        AccountRole.ANALYST,
        ANALYST_PASSWORD,
    )
    environment.add_account(
        OPERATOR_ID,
        AccountRole.OPERATOR,
        OPERATOR_PASSWORD,
    )

    return environment


def make_client(app: FastAPI, origin: str) -> TestClient:
    """Return a client that talks to the console as a browser would."""
    return TestClient(
        app,
        base_url=origin,
        follow_redirects=False,
    )


def csrf_from(response: httpx2.Response) -> str:
    """Extract the anti-CSRF token printed in a page."""
    match = _CSRF_PATTERN.search(response.text)

    if match is None:
        raise AssertionError("The page does not contain a CSRF token")

    return match.group(1)


def post_form(
    client: TestClient,
    path: str,
    data: dict[str, str],
    origin: str,
) -> httpx2.Response:
    """Send a form with the Origin header of the console."""
    return client.post(
        path,
        data=data,
        headers={"Origin": origin},
    )


def log_in(
    client: TestClient,
    origin: str,
    user_id: str,
    password: str,
) -> httpx2.Response:
    """Load the login page and submit the credentials."""
    page = client.get("/login")

    return post_form(
        client,
        "/login",
        {
            "user_id": user_id,
            "password": password,
            "csrf_token": csrf_from(page),
        },
        origin,
    )
