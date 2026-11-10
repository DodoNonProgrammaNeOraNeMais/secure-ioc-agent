import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters

from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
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


@pytest.fixture
def anyio_backend() -> str:
    """Run plan subprocess tests using asyncio."""
    return "asyncio"


def create_seeded_database(
    database_path: Path,
) -> None:
    """Create a database suitable for plan creation."""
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

    indicator_record = IndicatorRecord.from_indicator(
        record_id="IOC-0001",
        indicator=Indicator(
            indicator_type=IndicatorType.IPV4,
            value="203.0.113.18",
        ),
    )

    validation_request.indicator_links.append(
        RequestIndicator(
            indicator=indicator_record,
            proposed_action=ProposedAction.BLOCK,
        )
    )

    message = ReceivedMessage(
        id="MSG-0001",
        validation_request=validation_request,
        sender="security@resegoneretail.example",
        subject="Risposta alla richiesta REQ-0001",
        body_text="Bloccare 203.0.113.18.",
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

    engine.dispose()


def create_server_parameters(
    database_path: Path,
) -> StdioServerParameters:
    """Return parameters for the real plan-server subprocess."""
    project_root = Path(__file__).resolve().parents[2]

    return StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "secure_ioc_agent.mcp_server.plan_stdio",
            "--database",
            str(database_path),
        ],
        cwd=project_root,
        encoding="utf-8",
        encoding_error_handler="strict",
    )


@pytest.mark.anyio
async def test_real_plan_stdio_subprocess_creates_plan(
    tmp_path: Path,
) -> None:
    database_path = tmp_path / "plan-subprocess.db"
    create_seeded_database(database_path)

    server_parameters = create_server_parameters(
        database_path
    )

    async with Client(server_parameters) as client:
        tools_result = await client.list_tools()

        assert [tool.name for tool in tools_result.tools] == [
            "create_decision_plan"
        ]

        result = await client.call_tool(
            "create_decision_plan",
            {
                "plan_id": "PLAN-0001",
                "message_id": "MSG-0001",
                "request_id": "REQ-0001",
                "decisions": [
                    {
                        "indicator_type": "IPV4",
                        "normalized_value": "203.0.113.18",
                        "action": "BLOCK",
                        "reason": None,
                    }
                ],
            },
        )

    assert result.is_error is False
    assert result.structured_content is not None
    assert result.structured_content["plan_id"] == "PLAN-0001"
    assert result.structured_content["status"] == "AWAITING_APPROVAL"