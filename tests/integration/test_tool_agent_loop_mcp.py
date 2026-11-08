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
from secure_ioc_agent.harness.tool_agent_loop import (
    ToolAwareAgentHarness,
)
from secure_ioc_agent.harness.tool_dispatcher import (
    ToolDispatcher,
)
from secure_ioc_agent.mcp_server.unified_server import (
    create_unified_server,
)
from secure_ioc_agent.providers.models import ModelUsage
from secure_ioc_agent.providers.tool_models import (
    ModelToolCall,
    ModelToolDefinition,
    ToolCallingModelResponse,
    ToolConversationMessage,
)


class IntegrationProvider:
    """Request one real MCP tool, then return final text."""

    def __init__(self) -> None:
        self.call_count = 0

    def complete_with_tools(
        self,
        messages: tuple[
            ToolConversationMessage,
            ...,
        ],
        tools: tuple[ModelToolDefinition, ...],
    ) -> ToolCallingModelResponse:
        del tools
        self.call_count += 1

        if self.call_count == 1:
            return ToolCallingModelResponse(
                provider="fake-provider",
                model="fake-model",
                content=None,
                tool_calls=(
                    ModelToolCall(
                        call_id="CALL-0001",
                        name="get_validation_request",
                        arguments={
                            "request_id": "REQ-0001",
                        },
                    ),
                ),
                usage=ModelUsage(
                    input_tokens=10,
                    output_tokens=5,
                    total_tokens=15,
                ),
                duration_ms=10,
                finish_reason="tool_calls",
            )

        assert messages[-1].role == "tool"
        assert messages[-1].content is not None
        assert "REQ-0001" in messages[-1].content

        return ToolCallingModelResponse(
            provider="fake-provider",
            model="fake-model",
            content="La richiesta REQ-0001 è stata letta.",
            tool_calls=(),
            usage=ModelUsage(
                input_tokens=20,
                output_tokens=5,
                total_tokens=25,
            ),
            duration_ms=10,
            finish_reason="stop",
        )


class RejectConfirmation:
    """Reject any unexpected confirmation request."""

    def confirm(
        self,
        tool_name: str,
        arguments: dict[str, JsonValue],
    ) -> bool:
        del tool_name, arguments
        return False


def test_agent_calls_real_in_process_mcp_tool(
    tmp_path: Path,
) -> None:
    database_path = tmp_path / "agent-mcp.db"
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

    dispatcher = ToolDispatcher(
        tool_definitions=(
            ModelToolDefinition(
                name="get_validation_request",
                description="Read one validation request.",
                input_schema={
                    "type": "object",
                    "properties": {
                        "request_id": {
                            "type": "string",
                        },
                    },
                    "required": ["request_id"],
                    "additionalProperties": False,
                },
                requires_confirmation=False,
            ),
        ),
        executor=InProcessMcpToolExecutor(
            create_unified_server(session_factory)
        ),
        confirmation_provider=RejectConfirmation(),
        audit_logger=JsonlAuditLogger(
            tmp_path / "tools.jsonl"
        ),
    )
    provider = IntegrationProvider()
    harness = ToolAwareAgentHarness(
        provider=provider,
        dispatcher=dispatcher,
        audit_logger=JsonlAuditLogger(
            tmp_path / "agent.jsonl"
        ),
    )

    result = harness.run(
        run_id="RUN-0001",
        user_request="Leggi la richiesta REQ-0001.",
        system_prompt="Usa gli strumenti disponibili.",
    )

    assert result.completed is True
    assert result.iterations == 2
    assert result.tool_call_count == 1
    assert result.final_content == (
        "La richiesta REQ-0001 è stata letta."
    )
    assert result.token_usage.total_tokens == 40
    assert provider.call_count == 2

    engine.dispose()