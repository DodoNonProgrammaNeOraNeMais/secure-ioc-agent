from pathlib import Path

from secure_ioc_agent.audit.jsonl_logger import (
    JsonlAuditLogger,
)
from secure_ioc_agent.audit.models import JsonValue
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
from secure_ioc_agent.harness.tool_dispatcher import (
    ToolDispatcher,
    ToolDispatchStatus,
)
from secure_ioc_agent.mcp_server.unified_server import (
    create_unified_server,
)
from secure_ioc_agent.providers.tool_models import (
    ModelToolCall,
    ModelToolDefinition,
)


class RejectAllConfirmationProvider:
    """Reject any tool that unexpectedly requests confirmation."""

    def confirm(
        self,
        tool_name: str,
        arguments: dict[str, JsonValue],
    ) -> bool:
        del tool_name, arguments
        return False


def test_dispatches_read_call_to_real_mcp_server(
    tmp_path: Path,
) -> None:
    database_path = tmp_path / "dispatcher-mcp.db"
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

    server = create_unified_server(
        session_factory
    )
    executor = InProcessMcpToolExecutor(server)
    dispatcher = ToolDispatcher(
        tool_definitions=(
            ModelToolDefinition(
                name="get_validation_request",
                description=(
                    "Read one validation request."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "request_id": {
                            "type": "string",
                        },
                    },
                    "required": [
                        "request_id",
                    ],
                    "additionalProperties": False,
                },
                requires_confirmation=False,
            ),
        ),
        executor=executor,
        confirmation_provider=(
            RejectAllConfirmationProvider()
        ),
        audit_logger=JsonlAuditLogger(
            tmp_path / "audit.jsonl"
        ),
    )

    result = dispatcher.dispatch(
        run_id="RUN-0001",
        step=1,
        tool_call=ModelToolCall(
            call_id="CALL-0001",
            name="get_validation_request",
            arguments={
                "request_id": "REQ-0001",
            },
        ),
    )

    assert result.status is ToolDispatchStatus.SUCCEEDED
    assert result.structured_content is not None
    assert result.structured_content[
        "request_id"
    ] == "REQ-0001"