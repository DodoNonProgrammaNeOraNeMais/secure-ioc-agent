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
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.mcp_server.read_server import create_read_server


@pytest.fixture
def anyio_backend() -> str:
    """Run MCP integration tests using asyncio."""
    return "asyncio"


def create_seeded_server(
    tmp_path: Path,
) -> tuple[MCPServer[None], Engine]:
    """Create a server with two synthetic customers and contacts."""
    database_path = tmp_path / "sender-test.db"
    database_url = (
        f"sqlite+pysqlite:///{database_path.as_posix()}"
    )

    engine = create_sqlite_engine(database_url)
    create_database_schema(engine)
    session_factory = create_session_factory(engine)

    reference_time = datetime(
        2026,
        11,
        8,
        10,
        30,
        tzinfo=UTC,
    )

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
        valid_from=reference_time - timedelta(days=30),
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
        valid_from=reference_time - timedelta(days=30),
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
        session.commit()

    return create_read_server(session_factory), engine


@pytest.mark.anyio
async def test_lists_two_read_only_tools(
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
async def test_validates_authorized_sender(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "validate_message_sender",
            {
                "request_id": "REQ-0001",
                "sender": "security@ResegoneRetail.example",
                "received_at": (
                    "2026-11-08T10:30:00+00:00"
                ),
            },
        )

    assert result.is_error is False
    assert result.structured_content == {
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
async def test_rejects_sender_from_other_customer(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "validate_message_sender",
            {
                "request_id": "REQ-0001",
                "sender": (
                    "security@PizzoBadileCamuno.example"
                ),
                "received_at": (
                    "2026-11-08T10:30:00+00:00"
                ),
            },
        )

    assert result.is_error is False
    assert result.structured_content == {
        "request_found": True,
        "normalized_sender": (
            "security@pizzobadilecamuno.example"
        ),
        "customer_match": False,
        "authorized_contact": True,
        "valid_at_message_time": False,
        "authentication_verified": False,
        "contact_id": "CON-0002",
    }

    engine.dispose()


@pytest.mark.anyio
async def test_returns_tool_error_for_invalid_timestamp(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "validate_message_sender",
            {
                "request_id": "REQ-0001",
                "sender": "security@ResegoneRetail.example",
                "received_at": "2026-11-08 10:30:00",
            },
        )

    assert result.is_error is True
    assert result.structured_content is None
    assert len(result.content) == 1

    error_content = result.content[0]

    assert isinstance(error_content, TextContent)
    assert "timezone information" in error_content.text

    engine.dispose()