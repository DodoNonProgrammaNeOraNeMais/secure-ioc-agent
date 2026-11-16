"""Operator console: approval or denial of decision plans."""

from typing import Annotated

from fastapi import Depends, FastAPI, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.audit.console_audit import ConsoleAuditLog
from secure_ioc_agent.backend.operator_accounts import ConsoleKind
from secure_ioc_agent.mcp_server.clock import Clock, system_clock
from secure_ioc_agent.web.auth import SessionContext
from secure_ioc_agent.web.core import HOME_PATH, ConsoleCore
from secure_ioc_agent.web.settings import (
    ConsoleSettings,
    ConsoleSettingsError,
)


def create_operator_app(
    settings: ConsoleSettings,
    auth_session_factory: sessionmaker[Session],
    audit_log: ConsoleAuditLog,
    clock: Clock = system_clock,
) -> FastAPI:
    """Create the operator console: only OPERATOR accounts can log in."""
    if settings.kind is not ConsoleKind.OPERATOR:
        raise ConsoleSettingsError(
            "Operator console requires operator settings"
        )

    core = ConsoleCore(
        settings=settings,
        auth_session_factory=auth_session_factory,
        audit_log=audit_log,
        clock=clock,
    )

    @core.app.get(HOME_PATH)
    def home(
        request: Request,
        context: Annotated[
            SessionContext,
            Depends(core.require_session),
        ],
    ) -> Response:
        return core.render(
            request,
            "home.html",
            session_context=context,
        )

    return core.app
