from datetime import UTC, datetime, timedelta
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
    CustomerContact,
    CustomerStatus,
    ReceivedMessage,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.mcp_server.read_server import create_read_server

REFERENCE_TIME = datetime(
    2026,
    11,
    8,
    10,
    30,
    tzinfo=UTC,
)


@pytest.fixture
def anyio_backend() -> str:
    """Run MCP integration tests using asyncio."""
    return "asyncio"


def _message(
    message_id: str,
    sender: str,
    received_at: datetime,
    source_hash: str,
) -> ReceivedMessage:
    return ReceivedMessage(
        id=message_id,
        request_id="REQ-0001",
        sender=sender,
        subject="Risposta alla richiesta REQ-0001",
        body_text="Confermiamo il blocco dell'indirizzo IPv4 203.0.113.18.",
        source_hash=source_hash,
        received_at=received_at,
    )


def create_seeded_server(
    tmp_path: Path,
) -> tuple[MCPServer[None], Engine]:
    """Create a server with two customers, contacts and stored messages."""
    database_path = tmp_path / "sender-test.db"
    database_url = (
        f"sqlite+pysqlite:///{database_path.as_posix()}"
    )

    engine = create_sqlite_engine(database_url)
    create_database_schema(engine)
    session_factory = create_session_factory(engine)

    resegone_customer = Customer(
        id="CUS-0001",
        name="Resegone Retail S.r.l.",
        status=CustomerStatus.ACTIVE,
    )
    pizzo_badile_customer = Customer(
        id="CUS-0002",
        name="PizzoBadileCamuno S.r.l.",
        status=CustomerStatus.ACTIVE,
    )

    validation_request = ValidationRequest(
        id="REQ-0001",
        customer=resegone_customer,
        status=ValidationRequestStatus.AWAITING_RESPONSE,
    )

    resegone_contact = CustomerContact(
        id="CON-0001",
        customer=resegone_customer,
        display_email="security@ResegoneRetail.example",
        normalized_email=(
            "security@resegoneretail.example"
        ),
        is_authorized=True,
        valid_from=REFERENCE_TIME - timedelta(days=30),
        valid_until=None,
    )
    pizzo_badile_contact = CustomerContact(
        id="CON-0002",
        customer=pizzo_badile_customer,
        display_email=(
            "security@PizzoBadileCamuno.example"
        ),
        normalized_email=(
            "security@pizzobadilecamuno.example"
        ),
        is_authorized=True,
        valid_from=REFERENCE_TIME - timedelta(days=30),
        valid_until=None,
    )

    with session_factory() as session:
        session.add_all(
            [
                validation_request,
                pizzo_badile_customer,
                resegone_contact,
                pizzo_badile_contact,
            ]
        )
        session.flush()
        session.add_all(
            [
                _message(
                    "MSG-OK",
                    "security@ResegoneRetail.example",
                    REFERENCE_TIME,
                    "1" * 64,
                ),
                _message(
                    "MSG-OTHER",
                    "security@PizzoBadileCamuno.example",
                    REFERENCE_TIME,
                    "2" * 64,
                ),
                _message(
                    "MSG-EARLY",
                    "security@ResegoneRetail.example",
                    REFERENCE_TIME - timedelta(days=60),
                    "3" * 64,
                ),
            ]
        )
        session.commit()

    return create_read_server(session_factory), engine


@pytest.mark.anyio
async def test_lists_read_only_tools(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.list_tools()

    assert [tool.name for tool in result.tools] == [
        "get_validation_request",
        "validate_message_sender",
        "get_customer_security_lists",
        "correlate_message_indicators",
        "validate_indicator_decisions",
    ]

    engine.dispose()


@pytest.mark.anyio
async def test_validates_stored_authorized_sender(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "validate_message_sender",
            {"message_id": "MSG-OK"},
        )

    assert result.is_error is False
    assert result.structured_content == {
        "message_id": "MSG-OK",
        "request_id": "REQ-0001",
        "received_at": "2026-11-08T10:30:00+00:00",
        "request_found": True,
        "normalized_sender": (
            "security@resegoneretail.example"
        ),
        "customer_match": True,
        "authorized_contact": True,
        "valid_at_message_time": True,
        "authentication_verified": False,
        "contact_id": "CON-0001",
    }

    engine.dispose()


@pytest.mark.anyio
async def test_rejects_stored_sender_from_other_customer(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "validate_message_sender",
            {"message_id": "MSG-OTHER"},
        )

    assert result.is_error is False
    assert result.structured_content is not None
    assert result.structured_content["customer_match"] is False
    assert result.structured_content["valid_at_message_time"] is False
    assert result.structured_content["contact_id"] == "CON-0002"

    engine.dispose()


@pytest.mark.anyio
async def test_uses_stored_reception_time(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "validate_message_sender",
            {"message_id": "MSG-EARLY"},
        )

    assert result.is_error is False
    assert result.structured_content is not None
    assert result.structured_content["authorized_contact"] is True
    assert result.structured_content["valid_at_message_time"] is False

    engine.dispose()


@pytest.mark.anyio
async def test_returns_tool_error_for_unknown_message(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "validate_message_sender",
            {"message_id": "MSG-MISSING"},
        )

    assert result.is_error is True
    assert result.structured_content is None

    error_content = result.content[0]

    assert isinstance(error_content, TextContent)
    assert "Received message does not exist" in error_content.text

    engine.dispose()
