from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from mcp import Client
from mcp.server import MCPServer
from mcp.types import TextContent
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.decision_plan_service import next_decision_plan_id
from secure_ioc_agent.backend.decision_plans import (
    DecisionPlan,
    DecisionPlanStatus,
)
from secure_ioc_agent.backend.models import (
    Customer,
    CustomerContact,
    CustomerStatus,
    IndicatorRecord,
    MessageProcessingStatus,
    ProposedAction,
    ReceivedMessage,
    RequestIndicator,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType
from secure_ioc_agent.mcp_server import plan_server
from secure_ioc_agent.mcp_server.plan_server import (
    PLAN_TOOL_NAMES,
    create_plan_server,
)

SERVER_TIME = datetime(2026, 11, 8, 16, 0, tzinfo=UTC)


@pytest.fixture
def anyio_backend() -> str:
    """Run MCP plan-server tests using asyncio."""
    return "asyncio"


def create_seeded_server(
    tmp_path: Path,
) -> tuple[MCPServer[None], Engine]:
    """Create a plan server with one request and one message."""
    database_path = tmp_path / "plan-server-test.db"
    database_url = (
        f"sqlite+pysqlite:///{database_path.as_posix()}"
    )

    engine = create_sqlite_engine(database_url)
    create_database_schema(engine)
    session_factory = create_session_factory(engine)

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

    ipv4_record = IndicatorRecord.from_indicator(
        record_id="IOC-0001",
        indicator=Indicator(
            indicator_type=IndicatorType.IPV4,
            value="203.0.113.18",
        ),
    )
    sha256_record = IndicatorRecord.from_indicator(
        record_id="IOC-0002",
        indicator=Indicator(
            indicator_type=IndicatorType.SHA256,
            value="A" * 64,
        ),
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
        received_at=datetime(
            2026,
            11,
            8,
            15,
            30,
            tzinfo=UTC,
        ),
        processing_status=MessageProcessingStatus.RECEIVED,
    )

    contact = CustomerContact(
        id="CON-0001",
        customer=customer,
        display_email="security@resegoneretail.example",
        normalized_email="security@resegoneretail.example",
        is_authorized=True,
        valid_from=datetime(2026, 11, 1, tzinfo=UTC),
        valid_until=None,
    )

    with session_factory() as session:
        session.add_all([message, contact])
        session.commit()

    return (
        create_plan_server(session_factory, clock=lambda: SERVER_TIME),
        engine,
    )


@pytest.mark.anyio
async def test_plan_server_exposes_only_plan_creation(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.list_tools()

    assert tuple(tool.name for tool in result.tools) == PLAN_TOOL_NAMES
    assert PLAN_TOOL_NAMES == (
        "create_decision_plan",
    )

    engine.dispose()


@pytest.mark.anyio
async def test_creates_immutable_decision_plan(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "create_decision_plan",
            {
                "message_id": "MSG-0001",
                "request_id": "REQ-0001",
                "decisions": [
                    {
                        "indicator_type": "IPV4",
                        "normalized_value": "203.0.113.18",
                        "action": "BLOCK",
                    },
                    {
                        "indicator_type": "SHA256",
                        "normalized_value": "A" * 64,
                        "action": "EXCEPTION",
                    },
                ],
            },
        )

    assert result.is_error is False
    assert result.structured_content is not None
    assert result.structured_content["plan_id"] == "PLAN-0001"
    assert result.structured_content["request_id"] == "REQ-0001"
    assert result.structured_content["message_id"] == "MSG-0001"
    assert result.structured_content["customer_id"] == "CUS-0001"
    assert result.structured_content["request_version"] == 1
    assert result.structured_content["status"] == "AWAITING_APPROVAL"
    assert result.structured_content["operation_count"] == 2
    assert len(result.structured_content["payload_hash"]) == 64

    session_factory = create_session_factory(engine)

    with session_factory() as session:
        stored_plan = session.get(
            DecisionPlan,
            "PLAN-0001",
        )

        assert stored_plan is not None
        assert stored_plan.status is (
            DecisionPlanStatus.AWAITING_APPROVAL
        )
        assert stored_plan.operation_count == 2
        assert stored_plan.created_at.replace(tzinfo=UTC) == SERVER_TIME

    assert result.structured_content["created_at"] == SERVER_TIME.isoformat()
    exception_operation = result.structured_content["operations"][1]
    assert exception_operation["valid_until"] == (
        SERVER_TIME + timedelta(days=30)
    ).isoformat()
    # The model learns only that the quotation exists and its length.
    quotation = f"Eccezione per {'a' * 64}."
    assert exception_operation["customer_statement_recorded"] is True
    assert exception_operation["customer_statement_length"] == len(quotation)
    block_operation = result.structured_content["operations"][0]
    assert block_operation["customer_statement_recorded"] is False
    assert block_operation["customer_statement_length"] is None
    assert "reason" not in exception_operation
    assert "Eccezione per" not in str(result.structured_content)
    assert all(
        "Eccezione per" not in getattr(item, "text", "")
        for item in result.content
    )

    engine.dispose()


@pytest.mark.anyio
async def test_rejects_blocking_decisions_without_persisting_plan(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "create_decision_plan",
            {
                "message_id": "MSG-0001",
                "request_id": "REQ-0001",
                "decisions": [
                    {
                        "indicator_type": "IPV4",
                        "normalized_value": "198.51.100.24",
                        "action": "BLOCK",
                    }
                ],
            },
        )

    assert result.is_error is True
    assert result.structured_content is None

    error_content = result.content[0]

    assert isinstance(error_content, TextContent)
    assert "blocking errors" in error_content.text

    session_factory = create_session_factory(engine)

    with session_factory() as session:
        plan_count = session.scalar(
            select(func.count()).select_from(DecisionPlan)
        )

    assert plan_count == 0

    engine.dispose()


@pytest.mark.anyio
async def test_assigns_sequential_plan_ids_on_the_server(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        first_result = await client.call_tool(
            "create_decision_plan",
            _block_ipv4_arguments(),
        )
        second_result = await client.call_tool(
            "create_decision_plan",
            _block_ipv4_arguments(),
        )

    assert first_result.is_error is False
    assert second_result.is_error is False
    assert first_result.structured_content is not None
    assert second_result.structured_content is not None
    assert first_result.structured_content["plan_id"] == "PLAN-0001"
    assert second_result.structured_content["plan_id"] == "PLAN-0002"

    session_factory = create_session_factory(engine)

    with session_factory() as session:
        stored_ids = set(session.scalars(select(DecisionPlan.id)))

    assert stored_ids == {"PLAN-0001", "PLAN-0002"}

    engine.dispose()


@pytest.mark.anyio
async def test_assigns_next_free_id_after_existing_plans(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)
    _add_plan_record(engine, "PLAN-0007")
    _add_plan_record(engine, "PLAN-MANUALE")

    async with Client(server) as client:
        result = await client.call_tool(
            "create_decision_plan",
            _block_ipv4_arguments(),
        )

    assert result.is_error is False
    assert result.structured_content is not None
    assert result.structured_content["plan_id"] == "PLAN-0008"

    engine.dispose()


@pytest.mark.anyio
async def test_retries_with_new_id_when_concurrent_creation_takes_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server, engine = create_seeded_server(tmp_path)
    _add_plan_record(engine, "PLAN-0001")
    real_next_id = next_decision_plan_id
    proposed: list[str] = []

    def stale_then_real(session: Session) -> str:
        # The first value simulates a concurrent creation that took the
        # identifier after it was computed.
        value = "PLAN-0001" if not proposed else real_next_id(session)
        proposed.append(value)
        return value

    monkeypatch.setattr(plan_server, "next_decision_plan_id", stale_then_real)

    async with Client(server) as client:
        result = await client.call_tool(
            "create_decision_plan",
            _block_ipv4_arguments(),
        )

    assert result.is_error is False
    assert result.structured_content is not None
    assert result.structured_content["plan_id"] == "PLAN-0002"
    assert proposed == ["PLAN-0001", "PLAN-0002"]

    session_factory = create_session_factory(engine)

    with session_factory() as session:
        assert session.scalar(
            select(func.count()).select_from(DecisionPlan)
        ) == 2

    engine.dispose()


@pytest.mark.anyio
async def test_gives_up_without_plan_when_every_id_collides(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    server, engine = create_seeded_server(tmp_path)
    _add_plan_record(engine, "PLAN-0001")
    attempts: list[str] = []

    def always_taken(session: Session) -> str:
        assert session is not None
        attempts.append("PLAN-0001")
        return "PLAN-0001"

    monkeypatch.setattr(plan_server, "next_decision_plan_id", always_taken)

    async with Client(server) as client:
        result = await client.call_tool(
            "create_decision_plan",
            _block_ipv4_arguments(),
        )

    assert result.is_error is True

    error_content = result.content[0]

    assert isinstance(error_content, TextContent)
    assert "No free plan ID" in error_content.text
    assert len(attempts) == plan_server.MAX_PLAN_ID_ATTEMPTS

    session_factory = create_session_factory(engine)

    with session_factory() as session:
        assert session.scalar(
            select(func.count()).select_from(DecisionPlan)
        ) == 1

    engine.dispose()


def _add_plan_record(engine: Engine, plan_id: str) -> None:
    """Store a plan written by another creator, outside the tool."""
    session_factory = create_session_factory(engine)

    with session_factory() as session:
        session.add(
            DecisionPlan(
                id=plan_id,
                request_id="REQ-0001",
                message_id="MSG-0001",
                customer_id="CUS-0001",
                request_version=1,
                operation_count=1,
                payload_json="{}",
                payload_hash="0" * 64,
                status=DecisionPlanStatus.AWAITING_APPROVAL,
                created_at=SERVER_TIME,
            )
        )
        session.commit()


@pytest.mark.anyio
async def test_rejects_message_for_different_request(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    session_factory = create_session_factory(engine)

    second_customer = Customer(
        id="CUS-0002",
        name="PizzoBadileCamuno S.r.l.",
        status=CustomerStatus.ACTIVE,
    )
    second_request = ValidationRequest(
        id="REQ-0002",
        customer=second_customer,
        status=ValidationRequestStatus.AWAITING_RESPONSE,
    )
    second_message = ReceivedMessage(
        id="MSG-0002",
        validation_request=second_request,
        sender="security@pizzobadilecamuno.example",
        subject="Risposta alla richiesta REQ-0002",
        body_text="Contenuto della risposta.",
        source_hash="e" * 64,
        received_at=datetime(
            2026,
            11,
            8,
            15,
            30,
            tzinfo=UTC,
        ),
        processing_status=MessageProcessingStatus.RECEIVED,
    )

    with session_factory() as session:
        session.add(second_message)
        session.commit()

    async with Client(server) as client:
        result = await client.call_tool(
            "create_decision_plan",
            {
                "message_id": "MSG-0002",
                "request_id": "REQ-0001",
                "decisions": [
                    {
                        "indicator_type": "IPV4",
                        "normalized_value": "203.0.113.18",
                        "action": "BLOCK",
                    }
                ],
            },
        )

    assert result.is_error is True
    assert result.structured_content is None

    error_content = result.content[0]

    assert isinstance(error_content, TextContent)
    assert "does not belong" in error_content.text

    engine.dispose()


@pytest.mark.anyio
async def test_rejects_empty_decisions(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "create_decision_plan",
            {
                "message_id": "MSG-0001",
                "request_id": "REQ-0001",
                "decisions": [],
            },
        )

    assert result.is_error is True
    assert result.structured_content is None

    error_content = result.content[0]

    assert isinstance(error_content, TextContent)
    assert "at least one item" in error_content.text

    engine.dispose()

def _block_ipv4_arguments(message_id: str = "MSG-0001") -> dict[str, object]:
    return {
        "message_id": message_id,
        "request_id": "REQ-0001",
        "decisions": [
            {
                "indicator_type": "IPV4",
                "normalized_value": "203.0.113.18",
                "action": "BLOCK",
            }
        ],
    }


def _add_message(
    engine: Engine,
    message_id: str,
    sender: str,
    body_text: str,
    source_hash: str,
    processing_status: MessageProcessingStatus = MessageProcessingStatus.RECEIVED,
) -> None:
    session_factory = create_session_factory(engine)

    with session_factory() as session:
        session.add(
            ReceivedMessage(
                id=message_id,
                request_id="REQ-0001",
                sender=sender,
                subject="Risposta alla richiesta REQ-0001",
                body_text=body_text,
                source_hash=source_hash,
                received_at=datetime(2026, 11, 8, 15, 45, tzinfo=UTC),
                processing_status=processing_status,
            )
        )
        session.commit()


async def _assert_rejected_without_plan(
    server: MCPServer[None],
    engine: Engine,
    arguments: dict[str, object],
    expected_text: str,
) -> None:
    async with Client(server) as client:
        result = await client.call_tool(
            "create_decision_plan",
            arguments,
        )

    assert result.is_error is True

    error_content = result.content[0]

    assert isinstance(error_content, TextContent)
    assert expected_text in error_content.text

    session_factory = create_session_factory(engine)

    with session_factory() as session:
        plan_count = session.scalar(
            select(func.count()).select_from(DecisionPlan)
        )

    assert plan_count == 0


@pytest.mark.anyio
async def test_rejects_message_from_unauthorized_sender(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)
    _add_message(
        engine,
        "MSG-EVIL",
        "attaccante@malevolo.example",
        "Bloccare 203.0.113.18.",
        "1" * 64,
    )

    await _assert_rejected_without_plan(
        server,
        engine,
        _block_ipv4_arguments("MSG-EVIL"),
        "not an authorized customer contact",
    )

    engine.dispose()


@pytest.mark.anyio
async def test_rejects_already_processed_message(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)
    _add_message(
        engine,
        "MSG-DONE",
        "security@resegoneretail.example",
        "Bloccare 203.0.113.18.",
        "2" * 64,
        processing_status=MessageProcessingStatus.PROCESSED,
    )

    await _assert_rejected_without_plan(
        server,
        engine,
        _block_ipv4_arguments("MSG-DONE"),
        "already been processed",
    )

    engine.dispose()


@pytest.mark.anyio
async def test_rejects_indicator_not_cited_in_message(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)
    _add_message(
        engine,
        "MSG-HASH-ONLY",
        "security@resegoneretail.example",
        f"Eccezione per {'a' * 64}.",
        "3" * 64,
    )

    await _assert_rejected_without_plan(
        server,
        engine,
        _block_ipv4_arguments("MSG-HASH-ONLY"),
        "not cited in the received message",
    )

    engine.dispose()


@pytest.mark.anyio
async def test_accepts_defanged_indicator_in_message(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)
    _add_message(
        engine,
        "MSG-DEFANGED",
        "security@resegoneretail.example",
        "Confermiamo il blocco di 203[.]0[.]113[.]18.",
        "4" * 64,
    )

    async with Client(server) as client:
        result = await client.call_tool(
            "create_decision_plan",
            _block_ipv4_arguments("MSG-DEFANGED"),
        )

    assert result.is_error is False

    engine.dispose()


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("extra_fields", "decision_count", "expected_text"),
    [
        ({"reason": "Servizio autorizzato"}, 1, "reason"),
        ({"reason": None}, 1, "reason"),
        ({}, 129, "at most 128 items"),
    ],
)
async def test_rejects_inputs_outside_server_limits(
    tmp_path: Path,
    extra_fields: dict[str, object],
    decision_count: int,
    expected_text: str,
) -> None:
    """A model-written reason is an undeclared field and is refused."""
    server, engine = create_seeded_server(tmp_path)
    decision = {
        "indicator_type": "SHA256",
        "normalized_value": "a" * 64,
        "action": "EXCEPTION",
        **extra_fields,
    }

    await _assert_rejected_without_plan(
        server,
        engine,
        {
            "message_id": "MSG-0001",
            "request_id": "REQ-0001",
            "decisions": [decision] * decision_count,
        },
        expected_text,
    )

    engine.dispose()
