from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from mcp import Client
from mcp.server import MCPServer
from mcp.types import TextContent
from sqlalchemy import Engine, func, select

from secure_ioc_agent.backend.approval_service import record_plan_approval
from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.decision_plan_service import (
    create_decision_plan,
)
from secure_ioc_agent.backend.decision_plans import (
    DecisionPlan,
    DecisionPlanStatus,
)
from secure_ioc_agent.backend.decision_validation import (
    CustomerDecisionAction,
    CustomerIndicatorDecision,
    validate_indicator_decisions,
)
from secure_ioc_agent.backend.models import (
    Customer,
    CustomerStatus,
    IndicatorRecord,
    MessageProcessingStatus,
    ProposedAction,
    ReceivedMessage,
    RequestIndicator,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.plan_approvals import (
    PlanApproval,
    PlanApprovalStatus,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.backend.security_lists import (
    BlocklistEntry,
    ExceptionEntry,
)
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType
from secure_ioc_agent.mcp_server.apply_server import (
    APPLY_TOOL_NAMES,
    create_apply_server,
)


@pytest.fixture
def anyio_backend() -> str:
    """Run MCP application tests using asyncio."""
    return "asyncio"


class FakeClock:
    """Controllable server clock for application tests."""

    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


def create_test_context(
    tmp_path: Path,
) -> tuple[
    MCPServer[None],
    Engine,
    FakeClock,
    str,
]:
    """Create one approved two-operation decision plan."""
    database_path = tmp_path / "apply-server-test.db"
    database_url = (
        f"sqlite+pysqlite:///{database_path.as_posix()}"
    )

    engine = create_sqlite_engine(database_url)
    create_database_schema(engine)
    session_factory = create_session_factory(engine)

    current_time = datetime(
        2026,
        11,
        8,
        16,
        30,
        tzinfo=UTC,
    )

    customer = Customer(
        id="CUS-0001",
        name="Resegone Retail S.r.l.",
        status=CustomerStatus.ACTIVE,
    )
    validation_request = ValidationRequest(
        id="REQ-0001",
        customer=customer,
        status=ValidationRequestStatus.AWAITING_RESPONSE,
    )

    ipv4_indicator = Indicator(
        indicator_type=IndicatorType.IPV4,
        value="203.0.113.18",
    )
    sha256_indicator = Indicator(
        indicator_type=IndicatorType.SHA256,
        value="A" * 64,
    )

    ipv4_record = IndicatorRecord.from_indicator(
        record_id="IOC-0001",
        indicator=ipv4_indicator,
    )
    sha256_record = IndicatorRecord.from_indicator(
        record_id="IOC-0002",
        indicator=sha256_indicator,
    )

    validation_request.indicator_links.extend(
        [
            RequestIndicator(
                indicator=ipv4_record,
                proposed_action=ProposedAction.BLOCK,
            ),
            RequestIndicator(
                indicator=sha256_record,
                proposed_action=ProposedAction.REVIEW,
            ),
        ]
    )

    message = ReceivedMessage(
        id="MSG-0001",
        validation_request=validation_request,
        sender="security@resegoneretail.example",
        subject="Risposta alla richiesta REQ-0001",
        body_text=(
            "Bloccare 203.0.113.18. "
            f"Eccezione per {'a' * 64}."
        ),
        source_hash="f" * 64,
        received_at=current_time,
        processing_status=MessageProcessingStatus.RECEIVED,
    )

    with session_factory() as session:
        session.add(message)
        session.commit()

        validation_result = validate_indicator_decisions(
            session=session,
            message_id="MSG-0001",
            request_id="REQ-0001",
            decisions=[
                CustomerIndicatorDecision(
                    indicator=ipv4_indicator,
                    action=CustomerDecisionAction.BLOCK,
                ),
                CustomerIndicatorDecision(
                    indicator=sha256_indicator,
                    action=CustomerDecisionAction.EXCEPTION,
                ),
            ],
            at_time=current_time,
        )

        details = create_decision_plan(
            session=session,
            plan_id="PLAN-0001",
            message_id="MSG-0001",
            validation_result=validation_result,
            created_at=current_time,
        )
        session.commit()

        record_plan_approval(
            session=session,
            approval_id="APR-0001",
            plan_id="PLAN-0001",
            approved_payload_hash=details.payload_hash,
            operator_id="OP-0001",
            decision="APPROVA",
            decided_at=current_time,
        )
        session.commit()

    clock = FakeClock(current_time + timedelta(seconds=30))

    return (
        create_apply_server(session_factory, clock=clock),
        engine,
        clock,
        details.payload_hash,
    )


@pytest.mark.anyio
async def test_apply_server_exposes_only_apply_tool(
    tmp_path: Path,
) -> None:
    server, engine, _, _ = create_test_context(tmp_path)

    async with Client(server) as client:
        result = await client.list_tools()

    assert tuple(tool.name for tool in result.tools) == APPLY_TOOL_NAMES
    assert APPLY_TOOL_NAMES == (
        "apply_approved_decision_plan",
    )

    engine.dispose()


@pytest.mark.anyio
async def test_atomically_applies_approved_plan(
    tmp_path: Path,
) -> None:
    server, engine, clock, payload_hash = (
        create_test_context(tmp_path)
    )

    async with Client(server) as client:
        result = await client.call_tool(
            "apply_approved_decision_plan",
            {
                "plan_id": "PLAN-0001",
                "approval_id": "APR-0001",
                "approved_payload_hash": payload_hash,
            },
        )

    assert result.is_error is False
    assert result.structured_content is not None
    assert result.structured_content["applied_at"] == clock.now.isoformat()
    assert result.structured_content is not None
    assert result.structured_content["plan_id"] == "PLAN-0001"
    assert result.structured_content["approval_id"] == "APR-0001"
    assert result.structured_content["request_id"] == "REQ-0001"
    assert result.structured_content["customer_id"] == "CUS-0001"
    assert result.structured_content["new_request_version"] == 2
    # Both indicators of the request are decided: the request is closed.
    assert result.structured_content["request_status"] == "CLOSED"
    assert result.structured_content["request_closed"] is True
    assert result.structured_content["operation_count"] == 2

    session_factory = create_session_factory(engine)

    with session_factory() as session:
        plan = session.get(DecisionPlan, "PLAN-0001")
        approval = session.get(PlanApproval, "APR-0001")
        request = session.get(ValidationRequest, "REQ-0001")
        message = session.get(ReceivedMessage, "MSG-0001")

        block_count = session.scalar(
            select(func.count()).select_from(BlocklistEntry)
        )
        exception_count = session.scalar(
            select(func.count()).select_from(ExceptionEntry)
        )

        assert plan is not None
        assert approval is not None
        assert request is not None
        assert message is not None

        assert plan.status is DecisionPlanStatus.APPLIED
        assert approval.status is PlanApprovalStatus.USED
        assert request.version == 2
        assert message.processing_status is (
            MessageProcessingStatus.PROCESSED
        )
        assert block_count == 1
        assert exception_count == 1

    engine.dispose()


@pytest.mark.anyio
async def test_rejects_expired_approval_without_writes(
    tmp_path: Path,
) -> None:
    server, engine, clock, payload_hash = (
        create_test_context(tmp_path)
    )
    clock.now += timedelta(seconds=270)

    async with Client(server) as client:
        result = await client.call_tool(
            "apply_approved_decision_plan",
            {
                "plan_id": "PLAN-0001",
                "approval_id": "APR-0001",
                "approved_payload_hash": payload_hash,
            },
        )

    assert result.is_error is True
    assert result.structured_content is None

    error_content = result.content[0]

    assert isinstance(error_content, TextContent)
    assert "expired" in error_content.text

    session_factory = create_session_factory(engine)

    with session_factory() as session:
        approval = session.get(PlanApproval, "APR-0001")

        block_count = session.scalar(
            select(func.count()).select_from(BlocklistEntry)
        )
        exception_count = session.scalar(
            select(func.count()).select_from(ExceptionEntry)
        )

        plan = session.get(DecisionPlan, "PLAN-0001")

        assert approval is not None
        assert plan is not None
        assert approval.status is PlanApprovalStatus.EXPIRED
        assert plan.status is DecisionPlanStatus.EXPIRED
        assert approval.used_at is None
        assert block_count == 0
        assert exception_count == 0

    engine.dispose()


@pytest.mark.anyio
async def test_rejects_wrong_hash_without_writes(
    tmp_path: Path,
) -> None:
    server, engine, _, _ = create_test_context(
        tmp_path
    )

    async with Client(server) as client:
        result = await client.call_tool(
            "apply_approved_decision_plan",
            {
                "plan_id": "PLAN-0001",
                "approval_id": "APR-0001",
                "approved_payload_hash": "0" * 64,
            },
        )

    assert result.is_error is True
    assert result.structured_content is None

    session_factory = create_session_factory(engine)

    with session_factory() as session:
        approval = session.get(PlanApproval, "APR-0001")

        assert approval is not None
        assert approval.status is PlanApprovalStatus.GRANTED

        assert session.scalar(
            select(func.count()).select_from(BlocklistEntry)
        ) == 0
        assert session.scalar(
            select(func.count()).select_from(ExceptionEntry)
        ) == 0

    engine.dispose()


@pytest.mark.anyio
async def test_rejects_reuse_of_applied_plan(
    tmp_path: Path,
) -> None:
    server, engine, clock, payload_hash = (
        create_test_context(tmp_path)
    )

    arguments = {
        "plan_id": "PLAN-0001",
        "approval_id": "APR-0001",
        "approved_payload_hash": payload_hash,
    }

    async with Client(server) as client:
        first_result = await client.call_tool(
            "apply_approved_decision_plan",
            arguments,
        )
        clock.now += timedelta(seconds=30)
        second_result = await client.call_tool(
            "apply_approved_decision_plan",
            arguments,
        )

    assert first_result.is_error is False
    assert second_result.is_error is True
    assert second_result.structured_content is None

    error_content = second_result.content[0]

    assert isinstance(error_content, TextContent)
    assert "not approved" in error_content.text

    session_factory = create_session_factory(engine)

    with session_factory() as session:
        assert session.scalar(
            select(func.count()).select_from(BlocklistEntry)
        ) == 1
        assert session.scalar(
            select(func.count()).select_from(ExceptionEntry)
        ) == 1

    engine.dispose()


@pytest.mark.anyio
async def test_expired_plan_cannot_be_retried(
    tmp_path: Path,
) -> None:
    server, engine, clock, payload_hash = create_test_context(
        tmp_path
    )
    clock.now += timedelta(hours=1)

    arguments = {
        "plan_id": "PLAN-0001",
        "approval_id": "APR-0001",
        "approved_payload_hash": payload_hash,
    }

    async with Client(server) as client:
        first_result = await client.call_tool(
            "apply_approved_decision_plan",
            arguments,
        )
        second_result = await client.call_tool(
            "apply_approved_decision_plan",
            arguments,
        )

    assert first_result.is_error is True
    assert second_result.is_error is True

    error_content = second_result.content[0]

    assert isinstance(error_content, TextContent)
    assert "not approved" in error_content.text

    engine.dispose()


def _create_second_approved_plan(
    engine: Engine,
    approved_at: datetime,
) -> str:
    """Create and approve a second plan on the same request version."""
    session_factory = create_session_factory(engine)

    with session_factory() as session:
        validation_result = validate_indicator_decisions(
            session=session,
            message_id="MSG-0001",
            request_id="REQ-0001",
            decisions=[
                CustomerIndicatorDecision(
                    indicator=Indicator(
                        indicator_type=IndicatorType.SHA256,
                        value="a" * 64,
                    ),
                    action=CustomerDecisionAction.EXCEPTION,
                ),
            ],
            at_time=approved_at,
        )
        details = create_decision_plan(
            session=session,
            plan_id="PLAN-0002",
            message_id="MSG-0001",
            validation_result=validation_result,
            created_at=approved_at,
        )
        session.commit()

        record_plan_approval(
            session=session,
            approval_id="APR-0002",
            plan_id="PLAN-0002",
            approved_payload_hash=details.payload_hash,
            operator_id="OP-0001",
            decision="APPROVA",
            decided_at=approved_at,
        )
        session.commit()

    return details.payload_hash


@pytest.mark.anyio
async def test_stale_approved_plan_becomes_failed(
    tmp_path: Path,
) -> None:
    server, engine, clock, payload_hash = create_test_context(
        tmp_path
    )
    second_hash = _create_second_approved_plan(
        engine,
        clock.now - timedelta(seconds=10),
    )

    async with Client(server) as client:
        first_result = await client.call_tool(
            "apply_approved_decision_plan",
            {
                "plan_id": "PLAN-0001",
                "approval_id": "APR-0001",
                "approved_payload_hash": payload_hash,
            },
        )
        second_result = await client.call_tool(
            "apply_approved_decision_plan",
            {
                "plan_id": "PLAN-0002",
                "approval_id": "APR-0002",
                "approved_payload_hash": second_hash,
            },
        )

    assert first_result.is_error is False
    assert second_result.is_error is True

    error_content = second_result.content[0]

    assert isinstance(error_content, TextContent)
    assert "version has changed" in error_content.text

    session_factory = create_session_factory(engine)

    with session_factory() as session:
        second_plan = session.get(DecisionPlan, "PLAN-0002")

        assert second_plan is not None
        assert second_plan.status is DecisionPlanStatus.FAILED

    engine.dispose()
