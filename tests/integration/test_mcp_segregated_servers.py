from pathlib import Path

import pytest
from mcp import Client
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
from secure_ioc_agent.harness.routing_mcp_executor import (
    create_routing_executor,
    require_matching_inventory,
)
from secure_ioc_agent.harness.tool_inventory import (
    create_secure_ioc_tool_definitions,
)
from secure_ioc_agent.mcp_server.apply_server import APPLY_TOOL_NAMES
from secure_ioc_agent.mcp_server.plan_server import PLAN_TOOL_NAMES
from secure_ioc_agent.mcp_server.read_server import READ_TOOL_NAMES
from secure_ioc_agent.mcp_server.segregated_servers import (
    SEGREGATED_TOOL_NAMES,
    SegregatedMcpServers,
    create_segregated_servers,
)

FORBIDDEN_TOOL_NAMES = {
    "approve_plan",
    "record_plan_approval",
    "consume_plan_approval",
    "deny_plan",
    "execute_sql",
}


@pytest.fixture
def anyio_backend() -> str:
    """Run segregated MCP tests using asyncio."""
    return "asyncio"


def create_seeded_servers(
    tmp_path: Path,
) -> tuple[SegregatedMcpServers, Engine]:
    """Create the three servers backed by temporary SQLite."""
    database_path = tmp_path / "segregated-servers-test.db"
    engine = create_sqlite_engine(
        f"sqlite+pysqlite:///{database_path.as_posix()}"
    )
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

    return create_segregated_servers(session_factory), engine


@pytest.mark.anyio
async def test_each_server_exposes_only_its_own_tools(
    tmp_path: Path,
) -> None:
    servers, engine = create_seeded_servers(tmp_path)

    exposed: dict[str, tuple[str, ...]] = {}

    for label, server in (
        ("read", servers.read),
        ("plan", servers.plan),
        ("apply", servers.apply),
    ):
        async with Client(server) as client:
            result = await client.list_tools()

        exposed[label] = tuple(tool.name for tool in result.tools)

    assert exposed["read"] == READ_TOOL_NAMES
    assert exposed["plan"] == PLAN_TOOL_NAMES
    assert exposed["apply"] == APPLY_TOOL_NAMES

    all_names = {
        name for names in exposed.values() for name in names
    }
    assert all_names.isdisjoint(FORBIDDEN_TOOL_NAMES)

    engine.dispose()


def test_routes_cover_inventory_exactly_once(
    tmp_path: Path,
) -> None:
    servers, engine = create_seeded_servers(tmp_path)

    routes = servers.tool_routes()

    assert tuple(routes) == SEGREGATED_TOOL_NAMES
    assert len(routes) == 7
    assert routes["get_validation_request"] is servers.read
    assert routes["validate_indicator_decisions"] is servers.read
    assert routes["create_decision_plan"] is servers.plan
    assert routes["apply_approved_decision_plan"] is servers.apply

    require_matching_inventory(
        inventory_names=(
            definition.name
            for definition in create_secure_ioc_tool_definitions()
        ),
        routed_names=routes,
    )

    engine.dispose()


def test_routing_executor_reaches_read_server(
    tmp_path: Path,
) -> None:
    servers, engine = create_seeded_servers(tmp_path)
    executor = create_routing_executor(servers.tool_routes())

    result = executor.execute(
        tool_name="get_validation_request",
        arguments={"request_id": "REQ-0001"},
    )

    assert result.success is True
    assert result.structured_content is not None
    assert result.structured_content["request_id"] == "REQ-0001"

    engine.dispose()


def test_read_server_cannot_execute_write_tools(
    tmp_path: Path,
) -> None:
    servers, engine = create_seeded_servers(tmp_path)
    read_only_executor = create_routing_executor(
        {"create_decision_plan": servers.read}
    )

    result = read_only_executor.execute(
        tool_name="create_decision_plan",
        arguments={
            "plan_id": "PLAN-X",
            "message_id": "MSG-0001",
            "request_id": "REQ-0001",
            "created_at": "2026-11-09T17:30:00+00:00",
            "decisions": [],
        },
    )

    assert result.success is False
    assert result.error_type == "McpToolError"

    engine.dispose()
