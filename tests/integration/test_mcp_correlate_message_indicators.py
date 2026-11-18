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
    MessageProcessingStatus,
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
    """Create an MCP server with one correlated message."""
    database_path = tmp_path / "correlation-test.db"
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
            "IOC confermato: 203.0.113.18, bloccatelo. "
            "IOC aggiuntivo: 198.51.100.24."
        ),
        source_hash="b" * 64,
        received_at=datetime(
            2026,
            11,
            8,
            14,
            30,
            tzinfo=UTC,
        ),
        processing_status=MessageProcessingStatus.RECEIVED,
    )

    unlinked_message = ReceivedMessage(
        id="MSG-0002",
        request_id=None,
        sender="security@resegoneretail.example",
        subject="Risposta senza riferimento",
        body_text="IOC: 203.0.113.18.",
        source_hash="c" * 64,
        received_at=datetime(
            2026,
            11,
            8,
            14,
            31,
            tzinfo=UTC,
        ),
        processing_status=MessageProcessingStatus.RECEIVED,
    )

    with session_factory() as session:
        session.add_all(
            [
                message,
                unlinked_message,
            ]
        )
        session.commit()

    return create_read_server(session_factory), engine


@pytest.mark.anyio
async def test_lists_four_read_only_tools(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.list_tools()

    assert tuple(tool.name for tool in result.tools) == READ_TOOL_NAMES

    engine.dispose()


@pytest.mark.anyio
async def test_correlates_message_indicators(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "correlate_message_indicators",
            {
                "message_id": "MSG-0001",
            },
        )

    assert result.is_error is False
    assert result.structured_content == {
        "message_id": "MSG-0001",
        "request_id": "REQ-0001",
        "extracted_indicators": [
            {
                "indicator_type": "IPV4",
                "normalized_value": "203.0.113.18",
            },
            {
                "indicator_type": "IPV4",
                "normalized_value": "198.51.100.24",
            },
        ],
        "matched_indicators": [
            {
                "indicator_type": "IPV4",
                "normalized_value": "203.0.113.18",
            }
        ],
        "missing_indicators": [
            {
                "indicator_type": "SHA256",
                "normalized_value": "a" * 64,
            }
        ],
        "unexpected_indicators": [
            {
                "indicator_type": "IPV4",
                "normalized_value": "198.51.100.24",
            }
        ],
        # Labels for the request's IOCs first, then the unexpected ones.
        "customer_intents": [
            {
                "indicator_type": "IPV4",
                "normalized_value": "203.0.113.18",
                "intent": "BLOCK_REQUESTED",
            },
            {
                "indicator_type": "SHA256",
                "normalized_value": "a" * 64,
                "intent": "UNCLEAR",
            },
            {
                "indicator_type": "IPV4",
                "normalized_value": "198.51.100.24",
                "intent": "UNCLEAR",
            },
        ],
        "message_suspicious": False,
    }
    # Only the label reaches the model, never the customer's words.
    assert "bloccatelo" not in str(result.content)

    engine.dispose()


@pytest.mark.anyio
async def test_returns_tool_error_for_unknown_message(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "correlate_message_indicators",
            {
                "message_id": "MSG-NOT-FOUND",
            },
        )

    assert result.is_error is True
    assert result.structured_content is None

    error_content = result.content[0]

    assert isinstance(error_content, TextContent)
    assert "Received message does not exist" in error_content.text

    engine.dispose()


@pytest.mark.anyio
async def test_returns_tool_error_for_unlinked_message(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "correlate_message_indicators",
            {
                "message_id": "MSG-0002",
            },
        )

    assert result.is_error is True
    assert result.structured_content is None

    error_content = result.content[0]

    assert isinstance(error_content, TextContent)
    assert "not associated" in error_content.text

    engine.dispose()


@pytest.mark.anyio
async def test_returns_tool_error_for_blank_message_id(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "correlate_message_indicators",
            {
                "message_id": "   ",
            },
        )

    assert result.is_error is True
    assert result.structured_content is None

    error_content = result.content[0]

    assert isinstance(error_content, TextContent)
    assert "message_id must be a non-blank string" in error_content.text

    engine.dispose()