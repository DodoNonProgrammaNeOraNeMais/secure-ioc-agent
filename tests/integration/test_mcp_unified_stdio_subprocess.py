import sys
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
    CustomerStatus,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.mcp_server.unified_server import (
    UNIFIED_TOOL_NAMES,
)


@pytest.fixture
def anyio_backend() -> str:
    """Run unified subprocess tests using asyncio."""
    return "asyncio"


def create_seeded_database(
    database_path: Path,
) -> None:
    """Create a database for the real unified subprocess."""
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

    engine.dispose()


def create_server_parameters(
    database_path: Path,
) -> StdioServerParameters:
    """Return parameters for the unified MCP subprocess."""
    project_root = Path(__file__).resolve().parents[2]

    return StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "secure_ioc_agent.mcp_server.unified_stdio",
            "--database",
            str(database_path),
        ],
        cwd=project_root,
        encoding="utf-8",
        encoding_error_handler="strict",
    )


@pytest.mark.anyio
async def test_real_unified_stdio_exposes_all_tools(
    tmp_path: Path,
) -> None:
    database_path = tmp_path / "unified-subprocess.db"
    create_seeded_database(database_path)

    server_parameters = create_server_parameters(
        database_path
    )

    async with Client(server_parameters) as client:
        tools_result = await client.list_tools()

        result = await client.call_tool(
            "get_validation_request",
            {
                "request_id": "REQ-0001",
            },
        )

    assert tuple(
        tool.name for tool in tools_result.tools
    ) == UNIFIED_TOOL_NAMES

    assert result.is_error is False
    assert result.structured_content is not None
    assert (
        result.structured_content["request_id"]
        == "REQ-0001"
    )