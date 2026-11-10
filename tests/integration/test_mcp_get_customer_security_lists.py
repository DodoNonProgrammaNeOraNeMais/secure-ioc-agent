from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from mcp import Client
from mcp.server import MCPServer
from sqlalchemy import Engine

from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.models import (
    Customer,
    CustomerStatus,
    IndicatorRecord,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.backend.security_lists import (
    BlocklistEntry,
    ExceptionEntry,
)
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType
from secure_ioc_agent.mcp_server.read_server import (
    READ_TOOL_NAMES,
    create_read_server,
)


@pytest.fixture
def anyio_backend() -> str:
    """Run MCP integration tests using asyncio."""
    return "asyncio"


REFERENCE_TIME = datetime(
    2026,
    11,
    8,
    14,
    0,
    tzinfo=UTC,
)


def create_seeded_server(
    tmp_path: Path,
    now: datetime = REFERENCE_TIME,
) -> tuple[MCPServer[None], Engine]:
    """Create a server containing active and expired list entries."""
    database_path = tmp_path / "security-lists-test.db"
    database_url = (
        f"sqlite+pysqlite:///{database_path.as_posix()}"
    )

    engine = create_sqlite_engine(database_url)
    create_database_schema(engine)
    session_factory = create_session_factory(engine)

    reference_time = REFERENCE_TIME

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

    blocklist_entry = BlocklistEntry(
        id="BLK-0001",
        customer=customer,
        indicator=ipv4_record,
        active=True,
        source_request_id="REQ-0001",
        created_at=reference_time - timedelta(days=1),
    )
    exception_entry = ExceptionEntry(
        id="EXC-0001",
        customer=customer,
        indicator=sha256_record,
        reason="Servizio autorizzato del cliente",
        valid_from=reference_time - timedelta(days=1),
        valid_until=reference_time + timedelta(days=30),
        active=True,
        source_request_id="REQ-0001",
        created_at=reference_time - timedelta(days=1),
    )

    with session_factory() as session:
        session.add_all(
            [
                validation_request,
                blocklist_entry,
                exception_entry,
            ]
        )
        session.commit()

    return (
        create_read_server(session_factory, clock=lambda: now),
        engine,
    )


@pytest.mark.anyio
async def test_lists_three_read_only_tools(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.list_tools()

    assert tuple(tool.name for tool in result.tools) == READ_TOOL_NAMES

    engine.dispose()


@pytest.mark.anyio
async def test_returns_active_security_lists(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "get_customer_security_lists",
            {
                "customer_id": "CUS-0001",
            },
        )

    assert result.is_error is False
    assert result.structured_content == {
        "customer_id": "CUS-0001",
        "customer_found": True,
        "evaluated_at": "2026-11-08T14:00:00+00:00",
        "blocklist_entries": [
            {
                "entry_id": "BLK-0001",
                "indicator_id": "IOC-0001",
                "indicator_type": "IPV4",
                "normalized_value": "203.0.113.18",
                "source_request_id": "REQ-0001",
                "created_at": "2026-11-07T14:00:00+00:00",
            }
        ],
        "exception_entries": [
            {
                "entry_id": "EXC-0001",
                "indicator_id": "IOC-0002",
                "indicator_type": "SHA256",
                "normalized_value": "a" * 64,
                "reason": "Servizio autorizzato del cliente",
                "valid_from": "2026-11-07T14:00:00+00:00",
                "valid_until": "2026-12-08T14:00:00+00:00",
                "source_request_id": "REQ-0001",
            }
        ],
    }

    engine.dispose()


@pytest.mark.anyio
async def test_returns_empty_lists_for_unknown_customer(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "get_customer_security_lists",
            {
                "customer_id": "CUS-NOT-FOUND",
            },
        )

    assert result.is_error is False
    assert result.structured_content == {
        "customer_id": "CUS-NOT-FOUND",
        "customer_found": False,
        "evaluated_at": "2026-11-08T14:00:00+00:00",
        "blocklist_entries": [],
        "exception_entries": [],
    }

    engine.dispose()


@pytest.mark.anyio
async def test_evaluates_lists_with_the_server_clock(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(
        tmp_path,
        now=REFERENCE_TIME + timedelta(days=40),
    )

    async with Client(server) as client:
        result = await client.call_tool(
            "get_customer_security_lists",
            {
                "customer_id": "CUS-0001",
            },
        )

    assert result.is_error is False
    assert result.structured_content is not None
    assert result.structured_content["evaluated_at"] == (
        "2026-12-18T14:00:00+00:00"
    )
    assert result.structured_content["exception_entries"] == []
    assert len(result.structured_content["blocklist_entries"]) == 1

    engine.dispose()
