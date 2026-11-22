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
from secure_ioc_agent.mcp_server.read_stdio import (
    build_database_url,
    create_stdio_server,
)


def test_builds_sqlite_url_from_database_path(
    tmp_path: Path,
) -> None:
    database_path = tmp_path / "secure-ioc-agent.db"

    database_url = build_database_url(
        str(database_path)
    )

    assert database_url == (
        f"sqlite+pysqlite:///{database_path.resolve().as_posix()}"
    )


@pytest.mark.parametrize(
    "invalid_path",
    [
        None,
        "",
        "   ",
        "database.txt",
        "database.exe",
    ],
)
def test_rejects_invalid_database_path(
    invalid_path: object,
) -> None:
    with pytest.raises((TypeError, ValueError)):
        build_database_url(invalid_path)


@pytest.mark.anyio
async def test_stdio_server_factory_exposes_only_read_tool(
    tmp_path: Path,
    anyio_backend: str,
) -> None:
    del anyio_backend

    database_path = tmp_path / "secure-ioc-agent.db"
    # The read server never creates tables: a writing component does.
    engine = create_sqlite_engine(build_database_url(str(database_path)))
    create_database_schema(engine)
    engine.dispose()
    server = create_stdio_server(str(database_path))

    async with Client(server) as client:
        tools_result = await client.list_tools()

        assert [tool.name for tool in tools_result.tools] == [
        "get_validation_request",
        "validate_message_sender",
        "get_customer_security_lists",
        "correlate_message_indicators",
        "validate_indicator_decisions",
    ]


@pytest.mark.anyio
async def test_stdio_server_reads_persisted_database(
    tmp_path: Path,
    anyio_backend: str,
) -> None:
    del anyio_backend

    database_path = tmp_path / "secure-ioc-agent.db"

    database_url = build_database_url(
        str(database_path)
    )

    # The read server never creates tables: a writing component does.
    sqlite_engine: Engine = create_sqlite_engine(database_url)
    create_database_schema(sqlite_engine)
    session_factory = create_session_factory(sqlite_engine)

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

    server = create_stdio_server(str(database_path))

    async with Client(server) as client:
        result = await client.call_tool(
            "get_validation_request",
            {
                "request_id": "REQ-0001",
            },
        )

    assert result.is_error is False
    assert result.structured_content is not None
    assert result.structured_content["request_id"] == "REQ-0001"
    assert result.structured_content["customer_id"] == "CUS-0001"

    sqlite_engine.dispose()