"""Decisions only on open requests (RT-20261118-02, F-01).

A CLOSED request has no allowed transition left: no plan may be created
from a reply to it, and an approved plan whose request is closed after
the approval is refused at application time and marked FAILED.
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from mcp import Client
from sqlalchemy import func, select

from secure_ioc_agent.backend.approval_service import record_plan_approval
from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.decision_plans import (
    DecisionPlan,
    DecisionPlanStatus,
)
from secure_ioc_agent.backend.message_eligibility import (
    MessageEligibilityError,
    require_message_eligible_for_plan,
)
from secure_ioc_agent.backend.message_ingestion import (
    register_received_message,
)
from secure_ioc_agent.backend.models import (
    ReceivedMessage,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.plan_approvals import (
    PlanApproval,
    PlanApprovalStatus,
)
from secure_ioc_agent.backend.request_lifecycle import change_request_status
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.backend.security_lists import (
    BlocklistEntry,
    ExceptionEntry,
)
from secure_ioc_agent.cli.seed_console_demo import (
    DEMO_OPERATOR_ID,
    PLAN_AWAITING_PARTIAL,
    RESEGONE_EMAIL,
    SHA_A,
    seed_console_demo_database,
)
from secure_ioc_agent.ingestion.indicator import Indicator
from secure_ioc_agent.mcp_server.apply_server import create_apply_server
from secure_ioc_agent.mcp_server.plan_server import create_plan_server

NOW = datetime(2026, 11, 18, 10, 0, tzinfo=UTC)


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def _clock() -> datetime:
    return NOW


def _demo_session_factory(tmp_path: Path):  # type: ignore[no-untyped-def]
    engine = create_sqlite_engine(
        f"sqlite+pysqlite:///{(tmp_path / 'ioc.db').as_posix()}"
    )
    create_database_schema(engine)
    session_factory = create_session_factory(engine)
    seed_console_demo_database(session_factory, clock=_clock)
    return engine, session_factory


def _register_reply_to_closed_request(session_factory) -> str:  # type: ignore[no-untyped-def]
    """A reply from the authorized contact, registered directly."""
    with session_factory() as session:
        registered = register_received_message(
            session=session,
            message_id="MSG-0099",
            request_id="REQ-0001",
            sender=RESEGONE_EMAIL,
            subject="Re: Richiesta di validazione IOC REQ-0001",
            body_text=f"Il file {SHA_A} ora va bloccato, grazie.",
            received_at=NOW,
        )
        session.commit()

    return registered.message_id


def _list_counts(session_factory) -> tuple[int, int]:  # type: ignore[no-untyped-def]
    with session_factory() as session:
        return (
            session.scalar(select(func.count()).select_from(BlocklistEntry)) or 0,
            session.scalar(select(func.count()).select_from(ExceptionEntry)) or 0,
        )


def test_eligibility_refuses_a_message_of_a_closed_request(tmp_path: Path) -> None:
    engine, session_factory = _demo_session_factory(tmp_path)
    message_id = _register_reply_to_closed_request(session_factory)

    with session_factory() as session:
        request = session.get(ValidationRequest, "REQ-0001")
        assert request is not None
        assert request.status is ValidationRequestStatus.CLOSED

        with pytest.raises(MessageEligibilityError, match="not open.*CLOSED"):
            require_message_eligible_for_plan(
                session=session,
                message_id=message_id,
                request_id="REQ-0001",
                indicators=(Indicator.from_raw("SHA256", SHA_A),),
            )

    engine.dispose()


@pytest.mark.anyio
async def test_plan_server_refuses_a_plan_on_a_closed_request(tmp_path: Path) -> None:
    engine, session_factory = _demo_session_factory(tmp_path)
    message_id = _register_reply_to_closed_request(session_factory)

    with session_factory() as session:
        plans_before = session.scalar(select(func.count()).select_from(DecisionPlan))

    async with Client(create_plan_server(session_factory, clock=_clock)) as client:
        result = await client.call_tool(
            "create_decision_plan",
            {
                "message_id": message_id,
                "request_id": "REQ-0001",
                "decisions": [
                    {
                        "indicator_type": "SHA256",
                        "normalized_value": SHA_A,
                        "action": "BLOCK",
                    }
                ],
            },
        )

    assert result.is_error is True
    assert "not open for decisions: CLOSED" in str(result.content)

    with session_factory() as session:
        assert (
            session.scalar(select(func.count()).select_from(DecisionPlan))
            == plans_before
        )
        message = session.get(ReceivedMessage, message_id)
        assert message is not None
        assert message.processing_status.value == "RECEIVED"

    engine.dispose()


@pytest.mark.anyio
async def test_apply_refuses_a_plan_whose_request_was_closed_after_approval(
    tmp_path: Path,
) -> None:
    engine, session_factory = _demo_session_factory(tmp_path)

    with session_factory() as session:
        plan = session.get(DecisionPlan, PLAN_AWAITING_PARTIAL)
        assert plan is not None
        payload_hash = plan.payload_hash
        record_plan_approval(
            session=session,
            approval_id="APR-0099",
            plan_id=PLAN_AWAITING_PARTIAL,
            approved_payload_hash=payload_hash,
            operator_id=DEMO_OPERATOR_ID,
            decision="APPROVA",
            decided_at=NOW - timedelta(seconds=30),
        )
        session.commit()

    # Closed after the approval: the version does not change.
    with session_factory() as session:
        request = session.get(ValidationRequest, "REQ-0003")
        assert request is not None
        version = request.version
        change_request_status(request, ValidationRequestStatus.CLOSED)
        session.commit()

    lists_before = _list_counts(session_factory)

    async with Client(create_apply_server(session_factory, clock=_clock)) as client:
        result = await client.call_tool(
            "apply_approved_decision_plan",
            {
                "plan_id": PLAN_AWAITING_PARTIAL,
                "approval_id": "APR-0099",
                "approved_payload_hash": payload_hash,
            },
        )

    assert result.is_error is True
    text = str(result.content)
    assert "not open for decisions: CLOSED" in text
    assert "now FAILED" in text
    assert _list_counts(session_factory) == lists_before

    with session_factory() as session:
        plan = session.get(DecisionPlan, PLAN_AWAITING_PARTIAL)
        approval = session.get(PlanApproval, "APR-0099")
        request = session.get(ValidationRequest, "REQ-0003")
        assert plan is not None and approval is not None and request is not None
        assert plan.status is DecisionPlanStatus.FAILED
        # The rollback leaves the approval unused; the plan can never run.
        assert approval.status is PlanApprovalStatus.GRANTED
        assert request.version == version

    engine.dispose()
