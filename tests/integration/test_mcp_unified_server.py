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
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.mcp_server.apply_server import APPLY_TOOL_NAMES
from secure_ioc_agent.mcp_server.plan_server import PLAN_TOOL_NAMES
from secure_ioc_agent.mcp_server.read_server import READ_TOOL_NAMES
from secure_ioc_agent.mcp_server.unified_server import (
    UNIFIED_TOOL_NAMES,
    create_unified_server,
)


@pytest.fixture
def anyio_backend() -> str:
    """Run unified MCP tests using asyncio."""
    return "asyncio"


def create_seeded_server(
    tmp_path: Path,
) -> tuple[MCPServer[None], Engine]:

    """Create a unified server backed by temporary SQLite."""
    database_path = tmp_path / "unified-server-test.db"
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

    return create_unified_server(session_factory), engine


@pytest.mark.anyio
async def test_unified_server_exposes_all_seven_tools(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.list_tools()

    actual_names = tuple(
        tool.name for tool in result.tools
    )

    assert actual_names == UNIFIED_TOOL_NAMES
    assert UNIFIED_TOOL_NAMES == (
        *READ_TOOL_NAMES,
        *PLAN_TOOL_NAMES,
        *APPLY_TOOL_NAMES,
    )
    assert len(actual_names) == 7

    engine.dispose()


@pytest.mark.anyio
async def test_unified_server_keeps_read_tool_functional(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.call_tool(
            "get_validation_request",
            {
                "request_id": "REQ-0001",
            },
        )

    assert result.is_error is False
    assert result.structured_content is not None
    assert (
        result.structured_content["request_id"]
        == "REQ-0001"
    )
    assert (
        result.structured_content["customer_id"]
        == "CUS-0001"
    )

    engine.dispose()


@pytest.mark.anyio
async def test_unified_server_does_not_expose_approval_tool(
    tmp_path: Path,
) -> None:
    server, engine = create_seeded_server(tmp_path)

    async with Client(server) as client:
        result = await client.list_tools()

    actual_names = {
        tool.name for tool in result.tools
    }

    forbidden_names = {
        "approve_plan",
        "record_plan_approval",
        "consume_plan_approval",
        "deny_plan",
    }

    assert actual_names.isdisjoint(
        forbidden_names
    )

    engine.dispose()