"""Create a new demonstration database for the two web consoles.

The file must not exist: nothing is ever added to a database already in
use. Customers, contacts, requests and indicators are inserted as plain
records; everything else goes through the backend services used by the
real workflow (message registration, decision validation, plan creation,
approval, application), each one called with an explicit timestamp taken
from the injected clock. Plan hashes, states and list entries are
therefore real and consistent with each other.

No account and no audit log is created: accounts are managed with
``manage_accounts`` and audit files are written only by real runs.
"""

import argparse
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.backend.approval_service import (
    APPROVAL_TTL_SECONDS,
    HumanApprovalDecision,
    PlanApprovalExpiredError,
    expire_plan_approval,
    record_plan_approval,
)
from secure_ioc_agent.backend.database import create_session_factory
from secure_ioc_agent.backend.decision_plan_service import (
    DecisionPlanDetails,
    create_decision_plan,
)
from secure_ioc_agent.backend.decision_validation import (
    CustomerDecisionAction,
    CustomerIndicatorDecision,
    validate_indicator_decisions,
)
from secure_ioc_agent.backend.demo_marker import mark_demo_database
from secure_ioc_agent.backend.message_eligibility import (
    require_message_eligible_for_plan,
)
from secure_ioc_agent.backend.message_ingestion import (
    register_received_message,
)
from secure_ioc_agent.backend.models import (
    Customer,
    CustomerContact,
    CustomerStatus,
    IndicatorRecord,
    RequestIndicator,
    ValidationRequest,
)
from secure_ioc_agent.backend.operator_accounts import AccountRole
from secure_ioc_agent.backend.plan_application_service import (
    apply_approved_decision_plan,
)
from secure_ioc_agent.backend.request_emails import (
    record_request_email,
    signer_for_account,
)
from secure_ioc_agent.backend.schema import create_schema_engine
from secure_ioc_agent.backend.validation_request_service import (
    CreatedValidationRequest,
    RequestedIndicator,
)
from secure_ioc_agent.demo.console_demo_data import (
    DEMO_ANALYSTS,
    DEMO_CONTACTS,
    DEMO_CUSTOMERS,
    DEMO_MESSAGES,
    DEMO_OPERATOR_ID,
    DEMO_REQUESTS,
    IP_CERVINO_A,
    IP_GRIGNA_A,
    IP_GRIGNA_B,
    IP_GRIGNA_C,
    IP_RESEGONE_NEW,
    IP_RESEGONE_OLD,
    PLAN_APPLIED_OLD,
    PLAN_APPLIED_RECENT,
    PLAN_AWAITING_EXCEPTION,
    PLAN_AWAITING_PARTIAL,
    PLAN_DENIED,
    PLAN_EXPIRED,
    SHA_A,
    SHA_B,
    SHA_C,
    SHA_E,
    SHA_F,
    DemoAnalyst,
    DemoRequest,
    sha256_indicator,
)
from secure_ioc_agent.demo.mailbox import (
    COMPANY_SENDER,
    request_email_body,
    request_subject,
)
from secure_ioc_agent.ingestion.indicator import Indicator
from secure_ioc_agent.mcp_server.clock import Clock, read_clock, system_clock
from secure_ioc_agent.mcp_server.input_limits import require_new_identifier
from secure_ioc_agent.web.user_messages import user_message


class ConsoleDemoSeedError(RuntimeError):
    """Raised when the demonstration database cannot be created."""


@dataclass(frozen=True, slots=True)
class ConsoleDemoSeedResult:
    """Immutable summary of the created demonstration data."""

    created_at: datetime
    customer_ids: tuple[str, ...]
    request_ids: tuple[str, ...]
    message_ids: tuple[str, ...]
    plan_ids: tuple[str, ...]
    database_id: str


def _block(indicator: Indicator) -> CustomerIndicatorDecision:
    return CustomerIndicatorDecision(
        indicator=indicator,
        action=CustomerDecisionAction.BLOCK,
    )


def _pending(indicator: Indicator) -> CustomerIndicatorDecision:
    return CustomerIndicatorDecision(
        indicator=indicator,
        action=CustomerDecisionAction.PENDING,
    )


def _exception(indicator: Indicator) -> CustomerIndicatorDecision:
    # The motivation is quoted by the plan service from the message.
    return CustomerIndicatorDecision(
        indicator=indicator,
        action=CustomerDecisionAction.EXCEPTION,
    )


def seed_console_demo_database(
    session_factory: sessionmaker[Session],
    clock: Clock = system_clock,
) -> ConsoleDemoSeedResult:
    """Fill an empty database with the demonstration data.

    Every timestamp is an offset from one reading of the clock, so the
    30-day exception is really active when the console is opened.
    """
    now = read_clock(clock)

    with session_factory() as session:
        if session.scalar(select(func.count()).select_from(Customer)):
            raise ConsoleDemoSeedError(
                "The database already contains data: the console demo "
                "can only be created in a new database file"
            )

        _insert_base_records(session, now)
        # Only this command marks a database as demonstrative: the
        # simulator refuses to start without the marker.
        database_id = mark_demo_database(session, now)
        session.commit()

    for message in DEMO_MESSAGES:
        with session_factory() as session:
            register_received_message(
                session=session,
                message_id=message.message_id,
                request_id=message.request_id,
                sender=message.sender,
                subject=message.subject,
                body_text=message.body,
                received_at=now + message.received,
            )
            session.commit()

    # 45 days ago: block and exception applied. The exception lasted 30
    # days, so today it is in the history as expired.
    old_plan = _create_plan(
        session_factory,
        PLAN_APPLIED_OLD,
        "REQ-0001",
        "MSG-0001",
        (
            _block(IP_RESEGONE_OLD),
            _exception(sha256_indicator(SHA_A)),
        ),
        now + timedelta(days=-45),
    )
    _decide(
        session_factory,
        "APR-0001",
        old_plan,
        HumanApprovalDecision.APPROVE,
        now + timedelta(days=-45, minutes=4),
    )
    _apply(
        session_factory,
        "APR-0001",
        old_plan,
        now + timedelta(days=-45, minutes=6),
    )

    # A few minutes ago: two blocks and one exception, active for 30 days.
    recent_plan = _create_plan(
        session_factory,
        PLAN_APPLIED_RECENT,
        "REQ-0002",
        "MSG-0002",
        (
            _block(IP_GRIGNA_A),
            _block(IP_GRIGNA_B),
            _exception(sha256_indicator(SHA_B)),
        ),
        now + timedelta(minutes=-20),
    )
    _decide(
        session_factory,
        "APR-0002",
        recent_plan,
        HumanApprovalDecision.APPROVE,
        now + timedelta(minutes=-16),
    )
    _apply(
        session_factory,
        "APR-0002",
        recent_plan,
        now + timedelta(minutes=-14),
    )

    # Denied six days ago: the plan blocked the hash that the customer
    # had asked to keep pending.
    denied_plan = _create_plan(
        session_factory,
        PLAN_DENIED,
        "REQ-0005",
        "MSG-0007",
        (
            _block(IP_GRIGNA_C),
            _block(sha256_indicator(SHA_F)),
        ),
        now + timedelta(days=-6, hours=2),
    )
    _decide(
        session_factory,
        "APR-0003",
        denied_plan,
        HumanApprovalDecision.DENY,
        now + timedelta(days=-6, hours=2, minutes=9),
    )

    # Approved, then applied too late: the approval lasts 300 seconds.
    expired_plan = _create_plan(
        session_factory,
        PLAN_EXPIRED,
        "REQ-0005",
        "MSG-0007",
        (
            _block(IP_GRIGNA_C),
            _pending(sha256_indicator(SHA_F)),
        ),
        now + timedelta(days=-6, hours=3),
    )
    expired_decided_at = now + timedelta(days=-6, hours=3, minutes=5)
    _decide(
        session_factory,
        "APR-0004",
        expired_plan,
        HumanApprovalDecision.APPROVE,
        expired_decided_at,
    )
    _apply_too_late(
        session_factory,
        "APR-0004",
        expired_plan,
        expired_decided_at + timedelta(seconds=APPROVAL_TTL_SECONDS + 60),
    )

    # The two plans left for the operator console.
    _create_plan(
        session_factory,
        PLAN_AWAITING_PARTIAL,
        "REQ-0003",
        "MSG-0003",
        (
            _block(IP_CERVINO_A),
            _pending(sha256_indicator(SHA_C)),
        ),
        now + timedelta(hours=-2),
    )
    _create_plan(
        session_factory,
        PLAN_AWAITING_EXCEPTION,
        "REQ-0004",
        "MSG-0005",
        (
            _block(IP_RESEGONE_NEW),
            _exception(sha256_indicator(SHA_E)),
        ),
        now + timedelta(hours=-1),
    )

    return ConsoleDemoSeedResult(
        created_at=now,
        database_id=database_id,
        customer_ids=tuple(item.customer_id for item in DEMO_CUSTOMERS),
        request_ids=tuple(item.request_id for item in DEMO_REQUESTS),
        message_ids=tuple(item.message_id for item in DEMO_MESSAGES),
        plan_ids=(
            PLAN_APPLIED_OLD,
            PLAN_APPLIED_RECENT,
            PLAN_AWAITING_PARTIAL,
            PLAN_AWAITING_EXCEPTION,
            PLAN_DENIED,
            PLAN_EXPIRED,
        ),
    )


def _insert_base_records(
    session: Session,
    now: datetime,
) -> None:
    """Insert customers, contacts, requests and their indicators."""
    customers = {
        item.customer_id: Customer(
            id=item.customer_id,
            name=item.name,
            status=CustomerStatus.ACTIVE,
            created_at=now + timedelta(days=-400),
        )
        for item in DEMO_CUSTOMERS
    }
    session.add_all(customers.values())

    for contact in DEMO_CONTACTS:
        session.add(
            CustomerContact(
                id=contact.contact_id,
                customer=customers[contact.customer_id],
                display_email=contact.email,
                normalized_email=contact.email,
                is_authorized=True,
                valid_from=now + contact.valid_from,
                valid_until=(
                    now + contact.valid_until
                    if contact.valid_until is not None
                    else None
                ),
            )
        )

    indicator_number = 0

    for request in DEMO_REQUESTS:
        validation_request = ValidationRequest(
            id=request.request_id,
            customer=customers[request.customer_id],
            status=request.status,
            created_at=now + request.created,
            sent_at=(
                now + request.sent if request.sent is not None else None
            ),
        )

        for indicator, proposed_action in request.indicators:
            indicator_number += 1
            record = IndicatorRecord.from_indicator(
                record_id=f"IOC-{indicator_number:04d}",
                indicator=indicator,
            )
            record.created_at = now + request.created
            validation_request.indicator_links.append(
                RequestIndicator(
                    indicator=record,
                    proposed_action=proposed_action,
                )
            )

        session.add(validation_request)

    session.flush()

    for position, request in enumerate(DEMO_REQUESTS):
        if request.sent is not None:
            _record_demo_email(
                session,
                request,
                customers[request.customer_id].name,
                DEMO_ANALYSTS[position % len(DEMO_ANALYSTS)],
                now + request.created,
                now + request.sent,
            )


def _record_demo_email(
    session: Session,
    request: DemoRequest,
    customer_name: str,
    analyst: DemoAnalyst,
    created_at: datetime,
    sent_at: datetime,
) -> None:
    """Store the email of one demo request, as the simulator would."""
    contact = next(
        item
        for item in DEMO_CONTACTS
        if item.customer_id == request.customer_id and item.valid_until is None
    )
    created = CreatedValidationRequest(
        request_id=request.request_id,
        customer_id=request.customer_id,
        customer_name=customer_name,
        recipient_contact_id=contact.contact_id,
        recipient_email=contact.email,
        indicators=tuple(
            RequestedIndicator(indicator=indicator, proposed_action=action)
            for indicator, action in request.indicators
        ),
        note=None,
        created_at=created_at,
    )
    signer = signer_for_account(analyst.user_id, analyst.name, AccountRole.ANALYST)
    record_request_email(
        session=session,
        request_id=request.request_id,
        sender=COMPANY_SENDER,
        recipient=contact.email,
        subject=request_subject(request.request_id),
        body_text=request_email_body(created, signer),
        sent_at=sent_at,
        sent_by=analyst.user_id,
        signer=signer,
    )


def _create_plan(
    session_factory: sessionmaker[Session],
    plan_id: str,
    request_id: str,
    message_id: str,
    decisions: tuple[CustomerIndicatorDecision, ...],
    created_at: datetime,
) -> DecisionPlanDetails:
    """Create one plan with the same steps as the plan MCP server."""
    with session_factory() as session:
        validation_result = validate_indicator_decisions(
            session=session,
            request_id=request_id,
            decisions=decisions,
            at_time=created_at,
            message_id=message_id,
        )
        details = create_decision_plan(
            session=session,
            plan_id=require_new_identifier(plan_id, field_name="plan_id"),
            message_id=message_id,
            validation_result=validation_result,
            created_at=created_at,
        )
        require_message_eligible_for_plan(
            session=session,
            message_id=message_id,
            request_id=request_id,
            indicators=(decision.indicator for decision in decisions),
        )
        session.commit()

    return details


def _decide(
    session_factory: sessionmaker[Session],
    approval_id: str,
    plan: DecisionPlanDetails,
    decision: HumanApprovalDecision,
    decided_at: datetime,
) -> None:
    """Record the operator's decision on the hash of the saved plan."""
    with session_factory() as session:
        record_plan_approval(
            session=session,
            approval_id=approval_id,
            plan_id=plan.plan_id,
            approved_payload_hash=plan.payload_hash,
            operator_id=DEMO_OPERATOR_ID,
            decision=decision.value,
            decided_at=decided_at,
        )
        session.commit()


def _apply(
    session_factory: sessionmaker[Session],
    approval_id: str,
    plan: DecisionPlanDetails,
    applied_at: datetime,
) -> None:
    """Apply an approved plan in one transaction.

    Every demo plan that is applied decides all the indicators of its
    request: the application closes the request by itself.
    """
    with session_factory() as session:
        result = apply_approved_decision_plan(
            session=session,
            plan_id=plan.plan_id,
            approval_id=approval_id,
            approved_payload_hash=plan.payload_hash,
            applied_at=applied_at,
        )

        if not result.request_closed:
            raise ConsoleDemoSeedError(
                f"Validation request {plan.request_id} was expected to be "
                "closed by the application"
            )

        session.commit()


def _apply_too_late(
    session_factory: sessionmaker[Session],
    approval_id: str,
    plan: DecisionPlanDetails,
    applied_at: datetime,
) -> None:
    """Try to apply after the approval expiry, as the apply server does.

    The application is refused, the transaction is rolled back and the
    expiry of approval and plan is persisted.
    """
    with session_factory() as session:
        try:
            apply_approved_decision_plan(
                session=session,
                plan_id=plan.plan_id,
                approval_id=approval_id,
                approved_payload_hash=plan.payload_hash,
                applied_at=applied_at,
            )
        except PlanApprovalExpiredError:
            session.rollback()
            expire_plan_approval(
                session=session,
                approval_id=approval_id,
                plan_id=plan.plan_id,
                at_time=applied_at,
            )
            session.commit()
            return

        session.rollback()

    raise ConsoleDemoSeedError(
        f"Plan {plan.plan_id} was expected to be refused as expired"
    )


def _validate_new_database_path(raw_value: str) -> Path:
    """Return the destination path; an existing file is refused."""
    path = Path(raw_value).expanduser().resolve()

    if path.suffix.lower() not in {".db", ".sqlite", ".sqlite3"}:
        raise ValueError("Database path must use .db, .sqlite or .sqlite3")

    if path.exists():
        raise ValueError(
            f"Database file already exists: {path}. The console demo is "
            "created only in a new file: choose another path"
        )

    path.parent.mkdir(parents=True, exist_ok=True)

    return path


def parse_arguments() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description=(
            "Create a new demonstration database for the analyst and "
            "operator consoles of Secure IOC Agent."
        )
    )
    parser.add_argument(
        "--database",
        required=True,
        help="Path of the new SQLite database file (must not exist).",
    )
    return parser.parse_args()


def main() -> None:
    """Create the demonstration database."""
    arguments = parse_arguments()
    engine = None
    database_path: Path | None = None

    try:
        database_path = _validate_new_database_path(arguments.database)
        engine = create_schema_engine(str(database_path))
        result = seed_console_demo_database(create_session_factory(engine))

        print("=== SECURE IOC AGENT CONSOLE DEMO SEED ===")
        print(f"Database: {database_path}")
        print(f"Riferimento temporale: {result.created_at.isoformat()}")
        print("Clienti: " + ", ".join(result.customer_ids))
        print("Richieste: " + ", ".join(result.request_ids))
        print("Messaggi: " + ", ".join(result.message_ids))
        print("Piani: " + ", ".join(result.plan_ids))
        print(
            f"Identificativo del database: {result.database_id} (la posta "
            "del simulatore va nella sottocartella con questo nome dentro "
            "--mail-dir)"
        )
        print(
            "Nessun account creato: usare "
            "python -m secure_ioc_agent.cli.manage_accounts"
        )
    except (ConsoleDemoSeedError, TypeError, ValueError) as exc:
        print(f"Errore: {user_message(exc)}", file=sys.stderr)

        if engine is not None and database_path is not None:
            print(
                "Il file creato è incompleto e non va usato: "
                f"{database_path}",
                file=sys.stderr,
            )

        raise SystemExit(1) from exc
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    main()
