"""Operator console: approval or denial of decision plans.

The decision is recorded by the same functions used by the approval
CLI (load_plan_for_approval, record_human_decision and, through them,
record_plan_approval): same checks, same 300-second validity that
starts when the decision is recorded, same single use. Nothing here
calls the model or an MCP server, and nothing changes the lists.
"""

import re
import secrets
from datetime import datetime
from typing import Annotated
from urllib.parse import quote

from fastapi import Depends, FastAPI, Form, Path, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import RedirectResponse, Response
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.audit.console_audit import (
    CHANNEL_CONSOLE,
    ConsoleAuditLog,
    record_plan_decision,
)
from secure_ioc_agent.audit.models import AuditEventType
from secure_ioc_agent.backend.approval_service import (
    APPROVAL_TTL_SECONDS,
    HumanApprovalDecision,
)
from secure_ioc_agent.backend.database import begin_immediate_transaction
from secure_ioc_agent.backend.operator_accounts import ConsoleKind
from secure_ioc_agent.backend.plan_approvals import (
    PlanApproval,
    PlanApprovalStatus,
)
from secure_ioc_agent.cli.approve_plan import (
    ApprovalCliError,
    load_plan_for_approval,
    record_human_decision,
)
from secure_ioc_agent.mcp_server.clock import Clock, read_clock, system_clock
from secure_ioc_agent.mcp_server.input_limits import (
    MAX_LOOKUP_LENGTH,
    NEW_IDENTIFIER_PATTERN,
)
from secure_ioc_agent.web.agent_command import (
    AgentCommandStyle,
    build_agent_command,
)
from secure_ioc_agent.web.auth import SessionContext, tokens_match
from secure_ioc_agent.web.core import (
    HOME_PATH,
    ConsoleCore,
    NavigationItem,
)
from secure_ioc_agent.web.operator_views import (
    HASH_SUFFIX_LENGTH,
    load_awaiting_plans,
    load_plan_approval,
    load_plan_detail,
)
from secure_ioc_agent.web.settings import (
    DEFAULT_PORTS,
    LOOPBACK_HOST,
    ConsoleSettings,
    ConsoleSettingsError,
)

PLANS_PATH = "/plans"
APPROVAL_ID_PREFIX = "APR-"
_APPROVAL_ID_ATTEMPTS = 5
_HASH_SUFFIX_PATTERN = re.compile(r"^[0-9a-f]{8}$")
_FULL_HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")
# Default of optional form fields: a missing field is handled as empty
# text and refused by the checks below.
_EMPTY = ""
DEFAULT_AGENT_DATABASE = r"data\secure-ioc-agent.db"
DEFAULT_AGENT_LOG_DIRECTORY = "logs"

MESSAGE_FORM = (
    "Dati della decisione non validi: ricaricare la pagina del piano. "
    "Nessuna decisione è stata registrata."
)
MESSAGE_MISSING_DECISION = (
    "Scegli se approvare o negare il piano. Nessuna decisione è stata "
    "registrata."
)
MESSAGE_INVALID_HASH_SUFFIX = (
    "Il codice di verifica è di 8 caratteri esadecimali (cifre 0-9 e "
    "lettere a-f). Nessuna decisione è stata registrata."
)
MESSAGE_MISSING_VERIFICATION = (
    "Per approvare spunta la casella di verifica. Nessuna decisione è "
    "stata registrata."
)
MESSAGE_PLAN_STATE = (
    "Il piano non è più in attesa di approvazione oppure non supera il "
    "controllo di integrità. Nessuna decisione è stata registrata."
)
MESSAGE_PLAN_CHANGED = (
    "Il piano è cambiato rispetto a quello mostrato. Rileggere il piano "
    "prima di decidere. Nessuna decisione è stata registrata."
)
MESSAGE_DATABASE_BUSY = (
    "Il database è occupato da un'altra operazione. Nessuna decisione è "
    "stata registrata: riprovare tra qualche secondo."
)
MESSAGE_HASH = (
    "Il codice di verifica non corrisponde al piano. "
    "Nessuna decisione è stata registrata."
)
MESSAGE_REAUTH = (
    "Password non valida. Nessuna decisione è stata registrata. Dopo 5 "
    "tentativi l'account resta bloccato 15 minuti."
)


def form_error(
    decision: str,
    hash_suffix: str,
    displayed_hash: str,
    verified: str,
) -> tuple[str, str] | None:
    """Return audit reason and message of the first invalid form field.

    The operator is already authenticated: a precise message reveals
    nothing that the page does not already show. The hidden field with
    the displayed hash is never typed, so its message stays generic.
    """
    if decision not in {
        HumanApprovalDecision.APPROVE.value,
        HumanApprovalDecision.DENY.value,
    }:
        return "MISSING_DECISION", MESSAGE_MISSING_DECISION

    if _FULL_HASH_PATTERN.fullmatch(displayed_hash) is None:
        return "INVALID_FORM", MESSAGE_FORM

    if _HASH_SUFFIX_PATTERN.fullmatch(hash_suffix) is None:
        return "INVALID_HASH_SUFFIX", MESSAGE_INVALID_HASH_SUFFIX

    if decision == HumanApprovalDecision.APPROVE.value and verified != "on":
        return "MISSING_VERIFICATION", MESSAGE_MISSING_VERIFICATION

    return None


def duration_text(seconds: int) -> str:
    """Return a duration in Italian: whole minutes, otherwise seconds."""
    if seconds >= 60 and seconds % 60 == 0:
        minutes = seconds // 60
        return f"{minutes} minuto" if minutes == 1 else f"{minutes} minuti"

    return f"{seconds} secondo" if seconds == 1 else f"{seconds} secondi"


def new_approval_id() -> str:
    """Return a random approval ID in the project identifier format.

    16 hexadecimal characters come from the system random generator:
    the operator never chooses the identifier and cannot guess one.
    """
    approval_id = APPROVAL_ID_PREFIX + secrets.token_hex(8).upper()

    if NEW_IDENTIFIER_PATTERN.fullmatch(approval_id) is None:
        raise RuntimeError("Generated approval ID has an invalid format")

    return approval_id


def create_operator_app(
    settings: ConsoleSettings,
    auth_session_factory: sessionmaker[Session],
    data_session_factory: sessionmaker[Session],
    audit_log: ConsoleAuditLog,
    clock: Clock = system_clock,
    analyst_port: int = DEFAULT_PORTS[ConsoleKind.ANALYST],
    agent_database: str = DEFAULT_AGENT_DATABASE,
    agent_log_directory: str = DEFAULT_AGENT_LOG_DIRECTORY,
    agent_command_style: AgentCommandStyle = AgentCommandStyle.POWERSHELL,
) -> FastAPI:
    """Create the operator console: only OPERATOR accounts can log in.

    agent_database and agent_log_directory are the paths given to the
    console at start-up, as typed: they only appear in the command
    suggested to the analyst after an approval.
    """
    if settings.kind is not ConsoleKind.OPERATOR:
        raise ConsoleSettingsError(
            "Operator console requires operator settings"
        )

    analyst_url = f"http://{LOOPBACK_HOST}:{analyst_port}"
    core = ConsoleCore(
        settings=settings,
        auth_session_factory=auth_session_factory,
        audit_log=audit_log,
        navigation=(
            NavigationItem("Piani in attesa", HOME_PATH),
            NavigationItem(
                "Console analista",
                analyst_url + "/",
                outlined=True,
            ),
        ),
        clock=clock,
    )
    session_dependency = Depends(core.require_session)
    csrf_dependency = Depends(core.csrf_dependency())
    plan_id_parameter = Path(min_length=1, max_length=MAX_LOOKUP_LENGTH)

    def require_plan_id(plan_id: str) -> str:
        """Refuse identifiers with control or bidirectional characters."""
        if not plan_id.isprintable() or plan_id != plan_id.strip():
            raise RequestValidationError([])

        return plan_id

    def render_plan(
        request: Request,
        context: SessionContext,
        plan_id: str,
        error: str | None = None,
        status_code: int = 200,
    ) -> Response:
        with data_session_factory() as session:
            plan = load_plan_detail(session, plan_id)
            approval = load_plan_approval(session, plan_id)

        if plan is None:
            return core.not_found(request, context)

        return core.render(
            request,
            "plan_detail.html",
            {
                "plan": plan,
                "approval": approval,
                "error": error,
                "analyst_url": analyst_url,
                "ttl_text": duration_text(APPROVAL_TTL_SECONDS),
                "approve_value": HumanApprovalDecision.APPROVE.value,
                "deny_value": HumanApprovalDecision.DENY.value,
            },
            session_context=context,
            status_code=status_code,
        )

    @core.app.get(HOME_PATH)
    def awaiting_plans(
        request: Request,
        context: Annotated[SessionContext, session_dependency],
    ) -> Response:
        with data_session_factory() as session:
            plans = load_awaiting_plans(session)

        return core.render(
            request,
            "plans.html",
            {"plans": plans},
            session_context=context,
        )

    @core.app.get(PLANS_PATH + "/{plan_id}")
    def plan_detail(
        request: Request,
        context: Annotated[SessionContext, session_dependency],
        plan_id: Annotated[str, plan_id_parameter],
    ) -> Response:
        return render_plan(request, context, require_plan_id(plan_id))

    @core.app.get(PLANS_PATH + "/{plan_id}/outcome")
    def plan_outcome(
        request: Request,
        context: Annotated[SessionContext, session_dependency],
        plan_id: Annotated[str, plan_id_parameter],
    ) -> Response:
        require_plan_id(plan_id)

        with data_session_factory() as session:
            approval = load_plan_approval(session, plan_id)

        if approval is None:
            return core.not_found(request, context)

        granted = approval.status == PlanApprovalStatus.GRANTED.value
        now = read_clock(clock)
        remaining = int((approval.expires_at - now).total_seconds())

        return core.render(
            request,
            "plan_outcome.html",
            {
                "approval": approval,
                "granted": granted,
                "agent_command": (
                    build_agent_command(
                        database=agent_database,
                        log_directory=agent_log_directory,
                        plan_id=approval.plan_id,
                        approval_id=approval.approval_id,
                        payload_hash=approval.payload_hash,
                        decided_at=approval.created_at,
                        style=agent_command_style,
                    )
                    if granted
                    else None
                ),
                "expired": remaining <= 0,
                "remaining": (
                    f"{remaining // 60}:{remaining % 60:02d}"
                    if remaining > 0
                    else None
                ),
                "analyst_url": analyst_url,
            },
            session_context=context,
        )

    @core.app.post(PLANS_PATH + "/{plan_id}/decision")
    def decide(
        request: Request,
        context: Annotated[SessionContext, csrf_dependency],
        plan_id: Annotated[str, plan_id_parameter],
        decision: Annotated[str, Form(max_length=16)] = _EMPTY,
        hash_suffix: Annotated[str, Form(max_length=32)] = _EMPTY,
        displayed_hash: Annotated[str, Form(max_length=64)] = _EMPTY,
        verified: Annotated[str, Form(max_length=8)] = _EMPTY,
        password: Annotated[str, Form(max_length=1024)] = _EMPTY,
    ) -> Response:
        require_plan_id(plan_id)

        def refuse(
            reason: str,
            message: str,
            status_code: int,
        ) -> Response:
            core.audit_log.record(
                AuditEventType.PLAN_DECISION_REJECTED,
                success=False,
                details={
                    "operator_id": context.user_id,
                    "plan_id": plan_id,
                    "reason": reason,
                },
            )
            return render_plan(
                request,
                context,
                plan_id,
                error=message,
                status_code=status_code,
            )

        suffix = hash_suffix.strip().lower()
        invalid = form_error(decision, suffix, displayed_hash, verified)

        if invalid is not None:
            return refuse(invalid[0], invalid[1], 400)

        # First pass without writing: plan state, integrity and hash are
        # checked before the password, so a stale page does not consume
        # a login attempt.
        with data_session_factory() as session:
            try:
                summary = load_plan_for_approval(session, plan_id)
            except ApprovalCliError:
                return refuse("PLAN_NOT_AWAITING", MESSAGE_PLAN_STATE, 409)

        if not tokens_match(summary.payload_hash, displayed_hash):
            return refuse("PLAN_CHANGED", MESSAGE_PLAN_CHANGED, 409)

        if not tokens_match(
            summary.payload_hash[-HASH_SUFFIX_LENGTH:],
            suffix,
        ):
            return refuse("HASH_MISMATCH", MESSAGE_HASH, 409)

        if not core.auth.confirm_password(context, password):
            return refuse("PASSWORD_CHECK_FAILED", MESSAGE_REAUTH, 403)

        # The decision time is read here, after every check: the
        # validity of the approval starts from the decision.
        decided_at = read_clock(clock)

        try:
            _record_decision(
                data_session_factory=data_session_factory,
                audit_log=core.audit_log,
                plan_id=plan_id,
                displayed_hash=displayed_hash,
                operator_id=context.user_id,
                decision=decision,
                decided_at=decided_at,
            )
        except _PlanChangedError:
            return refuse("PLAN_CHANGED", MESSAGE_PLAN_CHANGED, 409)
        except (ApprovalCliError, IntegrityError):
            return refuse("PLAN_NOT_AWAITING", MESSAGE_PLAN_STATE, 409)
        except OperationalError:
            return refuse("DATABASE_BUSY", MESSAGE_DATABASE_BUSY, 503)

        return RedirectResponse(
            f"{PLANS_PATH}/{quote(plan_id, safe='')}/outcome",
            status_code=303,
        )

    return core.app


class _PlanChangedError(Exception):
    """Raised when the stored plan differs from the one that was shown."""


def _record_decision(
    data_session_factory: sessionmaker[Session],
    audit_log: ConsoleAuditLog,
    plan_id: str,
    displayed_hash: str,
    operator_id: str,
    decision: str,
    decided_at: datetime,
) -> None:
    """Record the decision in one transaction, as the approval CLI does.

    The plan is loaded and verified again inside the transaction that
    writes the approval. The audit event is written before the commit:
    without the event there is no decision.
    """
    with data_session_factory() as session:
        try:
            # Write lock before the checks: two decisions on the same plan
            # (console and CLI) are recorded one after the other.
            begin_immediate_transaction(session)
            summary = load_plan_for_approval(session, plan_id)

            if not tokens_match(summary.payload_hash, displayed_hash):
                raise _PlanChangedError

            approval_id = new_approval_id()

            for _ in range(_APPROVAL_ID_ATTEMPTS):
                if session.get(PlanApproval, approval_id) is None:
                    break

                approval_id = new_approval_id()

            details = record_human_decision(
                session=session,
                summary=summary,
                approval_id=approval_id,
                operator_id=operator_id,
                decision=decision,
                decided_at=decided_at,
            )
            record_plan_decision(
                audit_log,
                details,
                channel=CHANNEL_CONSOLE,
            )
            session.commit()
        except Exception:
            session.rollback()
            raise
