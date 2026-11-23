"""Human-operated CLI for approving or denying one decision plan."""

import argparse
import json
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.audit.console_audit import (
    APPROVAL_CLI_RUN_ID,
    CHANNEL_CLI,
    ConsoleAuditLog,
    record_plan_decision,
)
from secure_ioc_agent.audit.jsonl_logger import AuditLoggingError
from secure_ioc_agent.backend.approval_service import (
    APPROVAL_TTL_SECONDS,
    PlanApprovalDetails,
    PlanApprovalError,
    record_plan_approval,
)
from secure_ioc_agent.backend.database import (
    begin_immediate_transaction,
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.decision_plan_service import (
    verify_decision_plan_integrity,
)
from secure_ioc_agent.backend.decision_plans import (
    DecisionPlan,
    DecisionPlanStatus,
)
from secure_ioc_agent.backend.models import ReceivedMessage
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.harness.console_text import printable_for_console
from secure_ioc_agent.harness.plan_confirmation_context import (
    format_operation_lines,
)
from secure_ioc_agent.mcp_server.input_limits import (
    MAX_LOOKUP_LENGTH,
    NEW_IDENTIFIER_PATTERN,
)
from secure_ioc_agent.mcp_server.read_stdio import build_database_url
from secure_ioc_agent.web.user_messages import user_message

DEFAULT_AUDIT_LOG = "logs/approve-plan.jsonl"


class ApprovalCliError(ValueError):
    """Raised when the human approval CLI cannot continue safely."""


@dataclass(frozen=True, slots=True)
class PlanApprovalSummary:
    """Immutable plan information displayed before human approval."""

    plan_id: str
    request_id: str
    message_id: str
    customer_id: str
    request_version: int
    operation_count: int
    payload_json: str
    payload_hash: str
    status: DecisionPlanStatus
    created_at: datetime
    # Stored body of the plan's message: what the customer asks for each
    # indicator is computed from it and shown next to every operation.
    message_body: str | None = None


def load_plan_for_approval(
    session: Session,
    plan_id: object,
) -> PlanApprovalSummary:
    """Load and verify one plan before displaying it to the operator."""
    validated_plan_id = _require_lookup_text(
        plan_id,
        field_name="Plan ID",
    )

    plan = session.get(
        DecisionPlan,
        validated_plan_id,
    )

    if plan is None:
        raise ApprovalCliError(
            f"Decision plan does not exist: {validated_plan_id}"
        )

    if plan.status is not DecisionPlanStatus.AWAITING_APPROVAL:
        raise ApprovalCliError(
            "Decision plan is not awaiting approval"
        )

    if not verify_decision_plan_integrity(plan):
        raise ApprovalCliError(
            "Decision plan payload integrity check failed"
        )

    try:
        payload = json.loads(plan.payload_json)
    except json.JSONDecodeError as exc:
        raise ApprovalCliError(
            "Decision plan payload is not valid JSON"
        ) from exc

    if not isinstance(payload, dict):
        raise ApprovalCliError(
            "Decision plan payload must be a JSON object"
        )

    raw_operations = payload.get("operations")

    if (
        not isinstance(raw_operations, list)
        or len(raw_operations) != plan.operation_count
    ):
        raise ApprovalCliError(
            "Decision plan operation count does not match payload"
        )

    message = session.get(ReceivedMessage, plan.message_id)

    return PlanApprovalSummary(
        plan_id=plan.id,
        request_id=plan.request_id,
        message_id=plan.message_id,
        customer_id=plan.customer_id,
        request_version=plan.request_version,
        operation_count=plan.operation_count,
        payload_json=plan.payload_json,
        payload_hash=plan.payload_hash,
        status=plan.status,
        created_at=_as_utc(plan.created_at),
        message_body=message.body_text if message is not None else None,
    )


def record_human_decision(
    session: Session,
    summary: PlanApprovalSummary,
    approval_id: object,
    operator_id: object,
    decision: object,
    decided_at: object,
) -> PlanApprovalDetails:
    """Record the exact decision entered by the human operator."""
    validated_approval_id = _require_new_identifier(
        approval_id,
        field_name="Approval ID",
    )
    validated_operator_id = _require_lookup_text(
        operator_id,
        field_name="Operator ID",
    )

    if not isinstance(decision, str):
        raise TypeError(
            "Approval decision must be a string"
        )

    validated_decided_at = _require_aware_datetime(
        decided_at
    )

    try:
        return record_plan_approval(
            session=session,
            approval_id=validated_approval_id,
            plan_id=summary.plan_id,
            approved_payload_hash=summary.payload_hash,
            operator_id=validated_operator_id,
            decision=decision,
            decided_at=validated_decided_at,
        )
    except PlanApprovalError as exc:
        raise ApprovalCliError(str(exc)) from exc


def run_interactive_approval(
    session_factory: sessionmaker[Session],
    plan_id: object,
    approval_id: object,
    operator_id: object,
    decided_at: datetime | None = None,
    input_function: Callable[[str], str] = input,
    output_function: Callable[[str], None] = print,
    audit_log: ConsoleAuditLog | None = None,
) -> PlanApprovalDetails:
    """Display one plan and record the exact human response.

    Without an explicit timestamp the decision time is read after the
    operator answers, so the 300-second validity starts from the decision
    and not from the start of the CLI.

    With an audit log the decision is written there before the commit:
    when the event cannot be written the decision is rolled back.
    """
    # Identifiers typed by the operator are checked before the plan is
    # shown and before the prompt, with the same limits as the servers.
    _require_lookup_text(plan_id, field_name="Plan ID")
    _require_new_identifier(approval_id, field_name="Approval ID")
    _require_lookup_text(operator_id, field_name="Operator ID")

    with session_factory() as session:
        try:
            summary = load_plan_for_approval(
                session=session,
                plan_id=plan_id,
            )

            _display_plan(
                summary=summary,
                output_function=output_function,
            )

            try:
                decision = input_function(
                    "Digitare esattamente APPROVA oppure NEGA: "
                )
            except EOFError as exc:
                raise ApprovalCliError(
                    "Approval input was not provided"
                ) from exc

            # The plan was shown outside any write transaction, so the
            # database is never locked while the operator decides. The
            # decision is recorded under the write lock: record_plan_approval
            # checks again state, version and hash of the plan shown.
            session.rollback()

            try:
                begin_immediate_transaction(session)
            except OperationalError as exc:
                raise ApprovalCliError(
                    "Database is busy; no decision was recorded, retry later"
                ) from exc

            details = record_human_decision(
                session=session,
                summary=summary,
                approval_id=approval_id,
                operator_id=operator_id,
                decision=decision,
                decided_at=(
                    decided_at
                    if decided_at is not None
                    else datetime.now(UTC)
                ),
            )

            if audit_log is not None:
                record_plan_decision(
                    audit_log,
                    details,
                    channel=CHANNEL_CLI,
                )

            try:
                session.commit()
            except OperationalError as exc:
                raise ApprovalCliError(
                    "Database is busy; no decision was recorded, retry later"
                ) from exc
        except Exception:
            session.rollback()
            raise

    output_function(
        f"Decisione registrata: {details.status.value}"
    )
    output_function(
        f"Approval ID: {details.approval_id}"
    )
    output_function(
        f"Scadenza: {details.expires_at.isoformat()}"
    )

    return details


def _display_plan(
    summary: PlanApprovalSummary,
    output_function: Callable[[str], None],
) -> None:
    """Display the exact plan payload and approval boundary.

    Every stored value passes through printable_for_console: control
    and bidirectional characters are shown escaped, never interpreted
    by the terminal.
    """

    def show(text: str) -> None:
        output_function(printable_for_console(text))

    try:
        payload = json.loads(summary.payload_json)
    except json.JSONDecodeError:
        payload = {}

    operations = (
        payload.get("operations", [])
        if isinstance(payload, dict)
        else []
    )

    show("")
    show("=== PIANO DECISIONALE ===")
    show(f"Plan ID: {summary.plan_id}")
    show(f"Request ID: {summary.request_id}")
    show(f"Message ID: {summary.message_id}")
    show(f"Customer ID: {summary.customer_id}")
    show(f"Request version: {summary.request_version}")
    show(f"Numero operazioni: {summary.operation_count}")
    show(f"Stato: {summary.status.value}")
    show(f"Creato il: {summary.created_at.isoformat()}")
    show("")
    show("Operazioni (lette dal database):")

    for line in format_operation_lines(operations, summary.message_body):
        show(line)

    show("")
    show("Payload canonico:")
    show(summary.payload_json)
    show("")
    show("SHA-256 del piano:")
    show(summary.payload_hash)
    output_function("")
    output_function(
        "L'approvazione sarà valida per "
        f"{APPROVAL_TTL_SECONDS} secondi."
    )
    output_function(
        "La decisione non applica ancora modifiche alle liste."
    )
    output_function("")


def _require_text(
    raw_value: object,
    field_name: str,
) -> str:
    """Return non-blank technical input."""
    if not isinstance(raw_value, str):
        raise TypeError(
            f"{field_name} must be a string"
        )

    value = raw_value.strip()

    if not value:
        raise ApprovalCliError(
            f"{field_name} cannot be blank"
        )

    return value


def _require_lookup_text(
    raw_value: object,
    field_name: str,
) -> str:
    """Return printable text of at most MAX_LOOKUP_LENGTH characters."""
    value = _require_text(raw_value, field_name=field_name)

    if len(value) > MAX_LOOKUP_LENGTH or not value.isprintable():
        raise ApprovalCliError(
            f"{field_name} must be printable text of at most "
            f"{MAX_LOOKUP_LENGTH} characters"
        )

    return value


def _require_new_identifier(
    raw_value: object,
    field_name: str,
) -> str:
    """Return an identifier for a new record in the project format."""
    value = _require_text(raw_value, field_name=field_name)

    if NEW_IDENTIFIER_PATTERN.fullmatch(value) is None:
        raise ApprovalCliError(
            f"{field_name} must use uppercase letters, digits and "
            "hyphens, at most 20 characters"
        )

    return value


def _require_aware_datetime(
    raw_value: object,
) -> datetime:
    """Return an aware UTC approval timestamp."""
    if not isinstance(raw_value, datetime):
        raise TypeError(
            "Approval timestamp must be a datetime"
        )

    if raw_value.tzinfo is None:
        raise ApprovalCliError(
            "Approval timestamp must include timezone information"
        )

    return raw_value.astimezone(UTC)


def _as_utc(value: datetime) -> datetime:
    """Return an aware UTC timestamp."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)

    return value.astimezone(UTC)


def parse_arguments() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description=(
            "Review and approve or deny one Secure IOC decision plan."
        )
    )
    parser.add_argument(
        "--database",
        required=True,
        help="Path to the local SQLite database file.",
    )
    parser.add_argument(
        "--plan-id",
        required=True,
        help="Technical ID of the decision plan.",
    )
    parser.add_argument(
        "--approval-id",
        required=True,
        help="Technical ID assigned to the approval record.",
    )
    parser.add_argument(
        "--operator-id",
        required=True,
        help="Technical ID of the human operator.",
    )
    parser.add_argument(
        "--audit-log",
        default=DEFAULT_AUDIT_LOG,
        help=(
            "JSONL file that records the decision "
            f"(default: {DEFAULT_AUDIT_LOG})."
        ),
    )

    return parser.parse_args()


def main() -> None:
    """Run the interactive human approval workflow."""
    arguments = parse_arguments()

    try:
        database_url = build_database_url(
            arguments.database
        )
        engine = create_sqlite_engine(database_url)
        create_database_schema(engine)
        session_factory = create_session_factory(engine)

        try:
            run_interactive_approval(
                session_factory=session_factory,
                plan_id=arguments.plan_id,
                approval_id=arguments.approval_id,
                operator_id=arguments.operator_id,
                audit_log=ConsoleAuditLog(
                    arguments.audit_log,
                    run_id=APPROVAL_CLI_RUN_ID,
                ),
            )
        finally:
            engine.dispose()
    except (
        ApprovalCliError,
        AuditLoggingError,
        TypeError,
        ValueError,
    ) as exc:
        print(
            f"Errore: {user_message(exc)}",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()