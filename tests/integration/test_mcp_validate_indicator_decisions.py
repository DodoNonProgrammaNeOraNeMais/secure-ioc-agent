from datetime import UTC, datetime
from pathlib import Path

import pytest
from mcp import Client
from mcp.server import MCPServer
from mcp.types import TextContent
from sqlalchemy import Engine

from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.models import (
    Customer,
    CustomerStatus,
    IndicatorRecord,
    ProposedAction,
    ReceivedMessage,
    RequestIndicator,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType
from secure_ioc_agent.mcp_server.read_server import (
    READ_TOOL_NAMES,
    create_read_server,
)


@pytest.fixture
def anyio_backend() -> str:
    """Run MCP integration tests using asyncio."""
    return "asyncio"


def create_seeded_server(
    tmp_path: Path,
) -> tuple[MCPServer[None], Engine]:
    """Create a server with one request containing two original IOCs."""
    database_path = tmp_path / "decision-validation-test.db"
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

    with session_factory() as session:
        session.add(validation_request)
        session.add(
            ReceivedMessage(
                id="MSG-0001",
                request_id="REQ-0001",
                sender="it@resegone.example",
                subject="Re: REQ-0001",
                body_text=(
                    "Bloccate 203.0.113.18.\n\n"
                    f"Per {'a' * 64} vi chiediamo un'eccezione."
                ),
                source_hash="c" * 64,
                received_at=datetime(2026, 11, 8, 14, 0, tzinfo=UTC),
            )
        )
        session.commit()

    return (
        create_read_server(
            session_factory,
            clock=lambda: datetime(2026, 11, 8, 15, 0, tzinfo=UTC),
        ),
        engine,
    )


@pytest.mark.anyio
async def test_lists_decision_validation_tool(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.list_tools()

    assert tuple(tool.name for tool in result.tools) == READ_TOOL_NAMES
    assert "validate_indicator_decisions" in READ_TOOL_NAMES

    engine.dispose()


@pytest.mark.anyio
async def test_validates_block_and_exception_decisions(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "validate_indicator_decisions",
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
    assert result.structured_content == {
        "request_id": "REQ-0001",
        "customer_id": "CUS-0001",
        "has_blocking_errors": False,
        "decisions": [
            {
                "indicator_type": "IPV4",
                "normalized_value": "203.0.113.18",
                "action": "BLOCK",
                "status": "VALID",
                "blocking": False,
            },
            {
                "indicator_type": "SHA256",
                "normalized_value": "a" * 64,
                "action": "EXCEPTION",
                "status": "VALID",
                "blocking": False,
            },
        ],
    }

    engine.dispose()


@pytest.mark.anyio
async def test_marks_unexpected_indicator_as_blocking(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "validate_indicator_decisions",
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

    assert result.is_error is False
    assert result.structured_content is not None
    assert result.structured_content[
        "has_blocking_errors"
    ] is True
    assert result.structured_content["decisions"][0][
        "status"
    ] == "UNEXPECTED_INDICATOR"
    assert result.structured_content["decisions"][0][
        "blocking"
    ] is True

    engine.dispose()


@pytest.mark.anyio
async def test_rejects_invalid_indicator_type(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "validate_indicator_decisions",
            {
                "message_id": "MSG-0001",
                "request_id": "REQ-0001",
                "decisions": [
                    {
                        "indicator_type": "DOMAIN",
                        "normalized_value": "example.test",
                        "action": "BLOCK",
                    }
                ],
            },
        )

    assert result.is_error is True
    assert result.structured_content is None

    error_content = result.content[0]

    assert isinstance(error_content, TextContent)
    assert "Invalid indicator" in error_content.text

    engine.dispose()


@pytest.mark.anyio
async def test_rejects_invalid_action(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "validate_indicator_decisions",
            {
                "message_id": "MSG-0001",
                "request_id": "REQ-0001",
                "decisions": [
                    {
                        "indicator_type": "IPV4",
                        "normalized_value": "203.0.113.18",
                        "action": "DELETE",
                    }
                ],
            },
        )

    assert result.is_error is True
    assert result.structured_content is None

    error_content = result.content[0]

    assert isinstance(error_content, TextContent)
    assert "BLOCK, EXCEPTION, or PENDING" in error_content.text

    engine.dispose()


@pytest.mark.anyio
async def test_rejects_empty_decision_collection(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "validate_indicator_decisions",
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


def test_tool_does_not_write_to_database(
    tmp_path: Path,
) -> None:
    database_path = tmp_path / "write-check.db"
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

    with session_factory() as session:
        session.add(validation_request)
        session.commit()

    with session_factory() as session:
        request_before = session.get(
            ValidationRequest,
            "REQ-0001",
        )
        assert request_before is not None
        version_before = request_before.version

    server = create_read_server(session_factory)

    assert server is not None

    with session_factory() as session:
        request_after = session.get(
            ValidationRequest,
            "REQ-0001",
        )
        assert request_after is not None
        assert request_after.version == version_before

    engine.dispose()


@pytest.mark.anyio
async def test_rejects_a_model_written_reason(
    tmp_path: Path,
) -> None:
    """The model cannot write a motivation, not even to have it checked."""
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "validate_indicator_decisions",
            {
                "message_id": "MSG-0001",
                "request_id": "REQ-0001",
                "decisions": [
                    {
                        "indicator_type": "SHA256",
                        "normalized_value": "a" * 64,
                        "action": "EXCEPTION",
                        "reason": "Contatto autorizzato",
                    }
                ],
            },
        )

    assert result.is_error is True
    assert result.structured_content is None
    error_content = result.content[0]
    assert isinstance(error_content, TextContent)
    assert "reason" in error_content.text

    engine.dispose()
