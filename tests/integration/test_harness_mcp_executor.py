from pathlib import Path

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
from secure_ioc_agent.harness.mcp_executor import (
    InProcessMcpToolExecutor,
)
from secure_ioc_agent.mcp_server.unified_server import (
    create_unified_server,
)


def create_executor(
    tmp_path: Path,
) -> InProcessMcpToolExecutor:
    """Create an executor backed by one temporary unified server."""
    database_path = tmp_path / "executor-test.db"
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

    return InProcessMcpToolExecutor(
        create_unified_server(session_factory)
    )


def test_executes_successful_mcp_tool(
    tmp_path: Path,
) -> None:
    executor = create_executor(tmp_path)

    result = executor.execute(
        tool_name="get_validation_request",
        arguments={
            "request_id": "REQ-0001",
        },
    )

    assert result.success is True
    assert result.error_type is None
    assert result.duration_ms >= 0
    assert result.structured_content is not None
    assert result.structured_content[
        "request_id"
    ] == "REQ-0001"
    assert result.structured_content[
        "customer_id"
    ] == "CUS-0001"
    assert '"request_id":"REQ-0001"' in result.content


def test_normalizes_mcp_tool_error(
    tmp_path: Path,
) -> None:
    executor = create_executor(tmp_path)

    result = executor.execute(
        tool_name="get_validation_request",
        arguments={
            "request_id": "REQ-NOT-FOUND",
        },
    )

    assert result.success is False
    assert result.error_type == "McpToolError"
    assert result.structured_content is None
    assert "Validation request not found" in result.content


def test_rejects_blank_tool_name(
    tmp_path: Path,
) -> None:
    executor = create_executor(tmp_path)

    try:
        executor.execute(
            tool_name="   ",
            arguments={},
        )
    except ValueError as exc:
        assert "tool name" in str(exc)
    else:
        raise AssertionError(
            "Expected ValueError"
        )


def test_unknown_tool_returns_normalized_error(
    tmp_path: Path,
) -> None:
    executor = create_executor(tmp_path)

    result = executor.execute(
        tool_name="execute_sql",
        arguments={},
    )

    assert result.success is False
    assert result.error_type == "McpToolError"
    assert result.structured_content is None
    assert result.content
    assert result.duration_ms >= 0