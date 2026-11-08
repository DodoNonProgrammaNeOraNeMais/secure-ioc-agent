import sys
from pathlib import Path

import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters
from mcp.types import TextContent

from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.models import (
    Customer,
    CustomerStatus,
    IndicatorRecord,
    ProposedAction,
    RequestIndicator,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType


@pytest.fixture
def anyio_backend() -> str:
    """Run MCP subprocess tests using asyncio."""
    return "asyncio"


def create_seeded_database(database_path: Path) -> None:
    """Create a temporary database containing one validation request."""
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
        session.commit()

    engine.dispose()


def create_server_parameters(
    database_path: Path,
) -> StdioServerParameters:
    """Return parameters for launching the real MCP subprocess."""
    project_root = Path(__file__).resolve().parents[2]

    return StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "secure_ioc_agent.mcp_server.read_stdio",
            "--database",
            str(database_path),
        ],
        cwd=project_root,
        encoding="utf-8",
        encoding_error_handler="strict",
    )


@pytest.mark.anyio
async def test_real_stdio_subprocess_lists_only_read_tool(
    tmp_path: Path,
) -> None:
    database_path = tmp_path / "secure-ioc-agent.db"
    create_seeded_database(database_path)

    server_parameters = create_server_parameters(
        database_path
    )

    async with Client(server_parameters) as client:
        tools_result = await client.list_tools()

    assert [tool.name for tool in tools_result.tools] == [
        "get_validation_request",
        "validate_message_sender",
        "get_customer_security_lists",
        "correlate_message_indicators",
        "validate_indicator_decisions",
    ]

@pytest.mark.anyio
async def test_real_stdio_subprocess_reads_request(
    tmp_path: Path,
) -> None:
    database_path = tmp_path / "secure-ioc-agent.db"
    create_seeded_database(database_path)

    server_parameters = create_server_parameters(
        database_path
    )

    async with Client(server_parameters) as client:
        result = await client.call_tool(
            "get_validation_request",
            {
                "request_id": "REQ-0001",
            },
        )

    assert result.is_error is False
    assert result.structured_content == {
        "request_id": "REQ-0001",
        "customer_id": "CUS-0001",
        "customer_name": "Resegone Retail S.r.l.",
        "status": "AWAITING_RESPONSE",
        "version": 1,
        "indicators": [
            {
                "indicator_id": "IOC-0001",
                "indicator_type": "IPV4",
                "normalized_value": "203.0.113.18",
                "proposed_action": "BLOCK",
            },
            {
                "indicator_id": "IOC-0002",
                "indicator_type": "SHA256",
                "normalized_value": "a" * 64,
                "proposed_action": "REVIEW",
            },
        ],
    }


@pytest.mark.anyio
async def test_real_stdio_subprocess_returns_tool_error(
    tmp_path: Path,
) -> None:
    database_path = tmp_path / "secure-ioc-agent.db"
    create_seeded_database(database_path)

    server_parameters = create_server_parameters(
        database_path
    )

    async with Client(server_parameters) as client:
        result = await client.call_tool(
            "get_validation_request",
            {
                "request_id": "REQ-NOT-FOUND",
            },
        )

    assert result.is_error is True
    assert result.structured_content is None
    assert len(result.content) == 1

    error_content = result.content[0]

    assert isinstance(error_content, TextContent)
    assert "Validation request not found" in error_content.text