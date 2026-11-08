import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters

from secure_ioc_agent.backend.approval_service import record_plan_approval
from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.decision_plan_service import (
    create_decision_plan,
)
from secure_ioc_agent.backend.decision_validation import (
    CustomerDecisionAction,
    CustomerIndicatorDecision,
    validate_indicator_decisions,
)
from secure_ioc_agent.backend.models import (
    Customer,
    CustomerStatus,
    IndicatorRecord,
    MessageProcessingStatus,
    ProposedAction,
    ReceivedMessage,
    RequestIndicator,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType


@pytest.fixture
def anyio_backend() -> str:
    """Run application subprocess tests using asyncio."""
    return "asyncio"


def create_seeded_database(
    database_path: Path,
) -> tuple[datetime, str]:
    """Create an approved plan for the real apply subprocess."""
    database_url = (
        f"sqlite+pysqlite:///{database_path.as_posix()}"
    )
    engine = create_sqlite_engine(database_url)
    create_database_schema(engine)
    session_factory = create_session_factory(engine)

    current_time = datetime(
        2026,
        11,
        8,
        17,
        0,
        tzinfo=UTC,
    )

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

    indicator = Indicator(
        indicator_type=IndicatorType.IPV4,
        value="203.0.113.18",
    )
    indicator_record = IndicatorRecord.from_indicator(
        record_id="IOC-0001",
        indicator=indicator,
    )

    validation_request.indicator_links.append(
        RequestIndicator(
            indicator=indicator_record,
            proposed_action=ProposedAction.BLOCK,
        )
    )

    message = ReceivedMessage(
        id="MSG-0001",
        validation_request=validation_request,
        sender="security@resegoneretail.example",
        subject="Risposta alla richiesta REQ-0001",
        body_text="Bloccare 203.0.113.18.",
        source_hash="f" * 64,
        received_at=current_time,
        processing_status=MessageProcessingStatus.RECEIVED,
    )

    with session_factory() as session:
        session.add(message)
        session.commit()

        validation_result = validate_indicator_decisions(
            session=session,
            request_id="REQ-0001",
            decisions=[
                CustomerIndicatorDecision(
                    indicator=indicator,
                    action=CustomerDecisionAction.BLOCK,
                )
            ],
            at_time=current_time,
        )

        details = create_decision_plan(
            session=session,
            plan_id="PLAN-0001",
            message_id="MSG-0001",
            validation_result=validation_result,
            created_at=current_time,
        )
        session.commit()

        record_plan_approval(
            session=session,
            approval_id="APR-0001",
            plan_id="PLAN-0001",
            approved_payload_hash=details.payload_hash,
            operator_id="OP-0001",
            decision="APPROVA",
            decided_at=current_time,
        )
        session.commit()

    engine.dispose()

    return current_time, details.payload_hash


def create_server_parameters(
    database_path: Path,
) -> StdioServerParameters:
    """Return parameters for the real apply-server subprocess."""
    project_root = Path(__file__).resolve().parents[2]

    return StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "secure_ioc_agent.mcp_server.apply_stdio",
            "--database",
            str(database_path),
        ],
        cwd=project_root,
        encoding="utf-8",
        encoding_error_handler="strict",
    )


@pytest.mark.anyio
async def test_real_apply_stdio_subprocess_applies_plan(
    tmp_path: Path,
) -> None:
    database_path = tmp_path / "apply-subprocess.db"
    current_time, payload_hash = create_seeded_database(
        database_path
    )
    server_parameters = create_server_parameters(
        database_path
    )

    async with Client(server_parameters) as client:
        tools_result = await client.list_tools()

        assert [tool.name for tool in tools_result.tools] == [
            "apply_approved_decision_plan"
        ]

        result = await client.call_tool(
            "apply_approved_decision_plan",
            {
                "plan_id": "PLAN-0001",
                "approval_id": "APR-0001",
                "approved_payload_hash": payload_hash,
                "applied_at": (
                    current_time
                    + timedelta(seconds=30)
                ).isoformat(),
            },
        )

    assert result.is_error is False
    assert result.structured_content is not None
    assert result.structured_content["plan_id"] == "PLAN-0001"
    assert result.structured_content["operation_count"] == 1