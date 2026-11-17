"""Every MCP tool refuses arguments that its signature does not declare.

The MCP SDK ignores unknown top-level arguments by default: a model could
then pass a field such as plan_id and believe it was used. These tests
call every tool of the three segregated servers, so a change in the SDK
or a new tool without the strict argument model is found here.
"""

from pathlib import Path

import pytest
from mcp import Client
from mcp.server import MCPServer
from mcp.types import TextContent
from sqlalchemy import Engine, func, select

from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.decision_plans import DecisionPlan
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.mcp_server.segregated_servers import (
    SEGREGATED_TOOL_NAMES,
    create_segregated_servers,
)

_DECISION = {
    "indicator_type": "IPV4",
    "normalized_value": "203.0.113.18",
    "action": "BLOCK",
    "reason": None,
}

# Arguments of the right shape for each tool: the unknown field must be
# the only reason for the refusal.
VALID_ARGUMENTS: dict[str, dict[str, object]] = {
    "get_validation_request": {"request_id": "REQ-0001"},
    "validate_message_sender": {"message_id": "MSG-0001"},
    "get_customer_security_lists": {"customer_id": "CUS-0001"},
    "correlate_message_indicators": {"message_id": "MSG-0001"},
    "validate_indicator_decisions": {
        "request_id": "REQ-0001",
        "decisions": [_DECISION],
    },
    "create_decision_plan": {
        "message_id": "MSG-0001",
        "request_id": "REQ-0001",
        "decisions": [_DECISION],
    },
    "apply_approved_decision_plan": {
        "plan_id": "PLAN-0001",
        "approval_id": "APR-0001",
        "approved_payload_hash": "a" * 64,
    },
}


@pytest.fixture
def anyio_backend() -> str:
    """Run MCP tests using asyncio."""
    return "asyncio"


def _servers(tmp_path: Path) -> tuple[dict[str, MCPServer], Engine]:
    database_path = tmp_path / "extra-arguments.db"
    engine = create_sqlite_engine(
        f"sqlite+pysqlite:///{database_path.as_posix()}"
    )
    create_database_schema(engine)
    servers = create_segregated_servers(create_session_factory(engine))

    return servers.tool_routes(), engine


def test_valid_arguments_cover_every_tool() -> None:
    assert set(VALID_ARGUMENTS) == set(SEGREGATED_TOOL_NAMES)


@pytest.mark.anyio
@pytest.mark.parametrize("tool_name", SEGREGATED_TOOL_NAMES)
async def test_tool_refuses_unknown_argument(
    tmp_path: Path,
    tool_name: str,
) -> None:
    routes, engine = _servers(tmp_path)
    arguments = {**VALID_ARGUMENTS[tool_name], "unexpected_field": "x"}

    async with Client(routes[tool_name]) as client:
        result = await client.call_tool(tool_name, arguments)

    assert result.is_error is True
    assert result.structured_content is None

    error_content = result.content[0]

    assert isinstance(error_content, TextContent)
    assert "unexpected_field" in error_content.text
    assert "Extra inputs are not permitted" in error_content.text

    engine.dispose()


@pytest.mark.anyio
@pytest.mark.parametrize("tool_name", SEGREGATED_TOOL_NAMES)
async def test_published_schema_forbids_unknown_arguments(
    tmp_path: Path,
    tool_name: str,
) -> None:
    routes, engine = _servers(tmp_path)

    async with Client(routes[tool_name]) as client:
        listed = await client.list_tools()

    schemas = {tool.name: tool.input_schema for tool in listed.tools}

    assert schemas[tool_name]["additionalProperties"] is False

    engine.dispose()


@pytest.mark.anyio
async def test_plan_id_from_the_caller_is_refused_without_plan(
    tmp_path: Path,
) -> None:
    routes, engine = _servers(tmp_path)
    arguments = {
        **VALID_ARGUMENTS["create_decision_plan"],
        "plan_id": "PLAN-0001",
    }

    async with Client(routes["create_decision_plan"]) as client:
        result = await client.call_tool("create_decision_plan", arguments)

    assert result.is_error is True

    error_content = result.content[0]

    assert isinstance(error_content, TextContent)
    assert "plan_id" in error_content.text
    assert "Extra inputs are not permitted" in error_content.text

    with create_session_factory(engine)() as session:
        assert session.scalar(
            select(func.count()).select_from(DecisionPlan)
        ) == 0

    engine.dispose()
