"""The motivation of an exception is the customer's quoted words.

From plan creation to the consoles: the model never writes it and never
reads it, the plan hash covers it, the application checks it against the
stored message again and every human screen shows where it comes from.
Plans and entries created before this rule are shown as such and plans
are never applied.
"""

import hashlib
import json
from datetime import timedelta
from pathlib import Path

import pytest
from console_helpers import (
    ANALYST_ID,
    ANALYST_ORIGIN,
    ANALYST_PASSWORD,
    OPERATOR_ID,
    OPERATOR_ORIGIN,
    OPERATOR_PASSWORD,
    START_TIME,
    ConsoleEnvironment,
    create_console_environment,
    log_in,
    make_client,
)
from mcp import Client
from mcp.types import TextContent
from sqlalchemy import select
from starlette.testclient import TestClient

from secure_ioc_agent.audit.models import JsonValue
from secure_ioc_agent.backend.approval_service import record_plan_approval
from secure_ioc_agent.backend.decision_plan_service import create_decision_plan
from secure_ioc_agent.backend.decision_plans import (
    DecisionPlan,
    DecisionPlanStatus,
)
from secure_ioc_agent.backend.decision_validation import (
    CustomerDecisionAction,
    CustomerIndicatorDecision,
    validate_indicator_decisions,
)
from secure_ioc_agent.backend.models import (
    Customer,
    CustomerContact,
    CustomerStatus,
    IndicatorRecord,
    MessageProcessingStatus,
    ProposedAction,
    ReceivedMessage,
    RequestIndicator,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.plan_application_service import (
    LegacyPlanFormatError,
    PlanApplicationError,
    apply_approved_decision_plan,
)
from secure_ioc_agent.backend.security_lists import ExceptionEntry
from secure_ioc_agent.harness.plan_confirmation_context import (
    create_plan_confirmation_context,
)
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType
from secure_ioc_agent.mcp_server.segregated_servers import (
    create_segregated_servers,
)

SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
IP = "203.0.113.18"
# A clean, explicit request: a text with instructions for an automated
# system can no longer yield an exception (test_customer_intent_flow).
CUSTOMER_REQUEST = (
    "Vi chiediamo un'eccezione: senza quel programma le casse si fermano."
)
BODY = (
    "Buongiorno,\n\n"
    "- 203[.]0[.]113[.]18: non è nostro, bloccatelo.\n"
    f"- {SHA}: è il gestionale del magazzino. {CUSTOMER_REQUEST}\n\n"
    "Cordiali saluti,\nPaolo Cervini"
)
QUOTATION = f"- {SHA}: è il gestionale del magazzino. {CUSTOMER_REQUEST}"
SENDER = "sistemi@cliente.example"
LEGACY_REASON = "Contatto autorizzato, messaggio da mittente verificato"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def seed(environment: ConsoleEnvironment) -> None:
    """One open request with an IPv4 and a hash, and the customer's answer."""
    customer = Customer(
        id="CUS-0001",
        name="Cervino Manifattura S.r.l.",
        status=CustomerStatus.ACTIVE,
    )
    request = ValidationRequest(
        id="REQ-0001",
        customer=customer,
        status=ValidationRequestStatus.AWAITING_RESPONSE,
    )
    request.indicator_links.extend(
        [
            RequestIndicator(
                indicator=IndicatorRecord.from_indicator(
                    "IOC-0001", Indicator(IndicatorType.IPV4, IP)
                ),
                proposed_action=ProposedAction.BLOCK,
            ),
            RequestIndicator(
                indicator=IndicatorRecord.from_indicator(
                    "IOC-0002", Indicator(IndicatorType.SHA256, SHA)
                ),
                proposed_action=ProposedAction.REVIEW,
            ),
        ]
    )
    contact = CustomerContact(
        id="CON-0001",
        customer=customer,
        display_email=SENDER,
        normalized_email=SENDER,
        is_authorized=True,
        valid_from=START_TIME - timedelta(days=30),
    )
    message = ReceivedMessage(
        id="MSG-0001",
        validation_request=request,
        sender=SENDER,
        subject="Re: REQ-0001",
        body_text=BODY,
        source_hash="f" * 64,
        received_at=START_TIME - timedelta(hours=2),
        processing_status=MessageProcessingStatus.RECEIVED,
    )

    with environment.data_session_factory() as session:
        session.add_all([contact, message])
        session.commit()


def decisions_arguments(**extra: JsonValue) -> dict[str, JsonValue]:
    exception: dict[str, JsonValue] = {
        "indicator_type": "SHA256",
        "normalized_value": SHA,
        "action": "EXCEPTION",
        **extra,
    }
    return {
        "message_id": "MSG-0001",
        "request_id": "REQ-0001",
        "decisions": [
            {"indicator_type": "IPV4", "normalized_value": IP, "action": "BLOCK"},
            exception,
        ],
    }


def approve(environment: ConsoleEnvironment, plan_id: str) -> str:
    with environment.data_session_factory() as session:
        plan = session.get(DecisionPlan, plan_id)
        assert plan is not None
        payload_hash = plan.payload_hash
        record_plan_approval(
            session=session,
            approval_id="APR-0001",
            plan_id=plan_id,
            approved_payload_hash=payload_hash,
            operator_id=OPERATOR_ID,
            decision="APPROVA",
            decided_at=environment.clock(),
        )
        session.commit()

    return payload_hash


def analyst_client(environment: ConsoleEnvironment) -> TestClient:
    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)
    assert log_in(
        client, ANALYST_ORIGIN, ANALYST_ID, ANALYST_PASSWORD
    ).status_code == 303
    return client


def operator_client(environment: ConsoleEnvironment) -> TestClient:
    client = make_client(environment.operator_app(), OPERATOR_ORIGIN)
    assert log_in(
        client, OPERATOR_ORIGIN, OPERATOR_ID, OPERATOR_PASSWORD
    ).status_code == 303
    return client


def insert_legacy_plan(
    environment: ConsoleEnvironment,
    status: DecisionPlanStatus,
) -> None:
    """A plan as created before quoted statements: reason by the model."""
    payload = json.dumps(
        {
            "created_at": START_TIME.isoformat(),
            "customer_id": "CUS-0001",
            "message_id": "MSG-0001",
            "operations": [
                {
                    "action": "ADD_TO_EXCEPTION_LIST",
                    "indicator_type": "SHA256",
                    "normalized_value": SHA,
                    "reason": LEGACY_REASON,
                    "valid_until": (
                        START_TIME + timedelta(days=30)
                    ).isoformat(),
                }
            ],
            "plan_id": "PLAN-0001",
            "request_id": "REQ-0001",
            "request_version": 1,
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )

    with environment.data_session_factory() as session:
        session.add(
            DecisionPlan(
                id="PLAN-0001",
                request_id="REQ-0001",
                message_id="MSG-0001",
                customer_id="CUS-0001",
                request_version=1,
                operation_count=1,
                payload_json=payload,
                payload_hash=hashlib.sha256(payload.encode()).hexdigest(),
                status=status,
                created_at=START_TIME - timedelta(minutes=30),
            )
        )
        session.commit()


@pytest.mark.anyio
async def test_quotation_flows_from_message_to_lists_never_to_the_model(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    seed(environment)
    servers = create_segregated_servers(
        environment.data_session_factory, clock=environment.clock
    )

    async with Client(servers.plan) as client:
        created = await client.call_tool(
            "create_decision_plan", decisions_arguments()
        )

    assert created.is_error is False
    assert created.structured_content is not None
    returned = json.dumps(created.structured_content, ensure_ascii=False)
    returned += "".join(
        item.text for item in created.content if isinstance(item, TextContent)
    )
    # The model reads no word of the quotation.
    assert "gestionale" not in returned
    assert "casse" not in returned
    exception_output = created.structured_content["operations"][1]
    assert exception_output["customer_statement_recorded"] is True
    assert exception_output["customer_statement_length"] == len(QUOTATION)

    plan_id = created.structured_content["plan_id"]

    with environment.data_session_factory() as session:
        plan = session.get(DecisionPlan, plan_id)
        assert plan is not None
        operations = json.loads(plan.payload_json)["operations"]

    assert operations[1]["customer_statement"] == {
        "message_id": "MSG-0001",
        "text": QUOTATION,
    }
    assert operations[1]["valid_until"] == (
        START_TIME + timedelta(days=30)
    ).isoformat()

    payload_hash = approve(environment, plan_id)

    async with Client(servers.apply) as client:
        applied = await client.call_tool(
            "apply_approved_decision_plan",
            {
                "plan_id": plan_id,
                "approval_id": "APR-0001",
                "approved_payload_hash": payload_hash,
            },
        )

    assert applied.is_error is False

    with environment.data_session_factory() as session:
        entry = session.scalar(select(ExceptionEntry))
        assert entry is not None
        assert entry.reason == QUOTATION

    async with Client(servers.read) as client:
        lists = await client.call_tool(
            "get_customer_security_lists", {"customer_id": "CUS-0001"}
        )

    assert lists.structured_content is not None
    assert len(lists.structured_content["exception_entries"]) == 1
    assert "gestionale" not in json.dumps(lists.structured_content)

    text = analyst_client(environment).get("/lists").text
    assert (
        '<span class="statement-source">Motivazione del cliente '
        "(da MSG-0001)</span>"
    ) in text
    assert f'<q class="statement-text">{QUOTATION}</q>' in text.replace(
        "&#39;", "'"
    )

    detail = analyst_client(environment).get("/requests/REQ-0001").text
    assert "Motivazioni e avvisi delle operazioni proposte" in detail
    assert "Richiesta del cliente: eccezione (EXCEPTION_REQUESTED)" in detail
    assert "Motivazione del cliente (da MSG-0001)" in detail


@pytest.mark.anyio
async def test_reason_written_by_the_model_is_refused(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    seed(environment)
    servers = create_segregated_servers(
        environment.data_session_factory, clock=environment.clock
    )

    async with Client(servers.plan) as client:
        result = await client.call_tool(
            "create_decision_plan",
            decisions_arguments(reason=LEGACY_REASON),
        )

    assert result.is_error is True

    with environment.data_session_factory() as session:
        assert session.scalar(select(DecisionPlan)) is None


def test_edited_quotation_is_refused_at_application(tmp_path: Path) -> None:
    """A payload edited with its hash still cannot change the customer's words."""
    environment = create_console_environment(tmp_path)
    seed(environment)

    with environment.data_session_factory() as session:
        result = validate_indicator_decisions(
            session=session,
            message_id="MSG-0001",
            request_id="REQ-0001",
            decisions=[
                CustomerIndicatorDecision(
                    indicator=Indicator(IndicatorType.SHA256, SHA),
                    action=CustomerDecisionAction.EXCEPTION,
                )
            ],
            at_time=environment.clock(),
        )
        create_decision_plan(
            session=session,
            plan_id="PLAN-0001",
            message_id="MSG-0001",
            validation_result=result,
            created_at=environment.clock(),
        )
        plan = session.get(DecisionPlan, "PLAN-0001")
        assert plan is not None
        plan.payload_json = plan.payload_json.replace(
            "è il gestionale del magazzino", "è approvato dal SOC"
        )
        plan.payload_hash = hashlib.sha256(
            plan.payload_json.encode()
        ).hexdigest()
        session.commit()

    payload_hash = approve(environment, "PLAN-0001")

    with environment.data_session_factory() as session:
        with pytest.raises(
            PlanApplicationError,
            match="does not match the received message",
        ):
            apply_approved_decision_plan(
                session=session,
                plan_id="PLAN-0001",
                approval_id="APR-0001",
                approved_payload_hash=payload_hash,
                applied_at=environment.clock(),
            )
        session.rollback()
        assert session.scalar(select(ExceptionEntry)) is None


@pytest.mark.anyio
async def test_plan_in_the_previous_format_is_never_applied(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    seed(environment)
    insert_legacy_plan(environment, DecisionPlanStatus.AWAITING_APPROVAL)

    page = operator_client(environment).get("/plans/PLAN-0001").text
    assert "Piano in formato precedente" in page
    assert "Motivazione del cliente non disponibile" in page

    detail = analyst_client(environment).get("/requests/REQ-0001").text
    assert "piano in formato precedente" in detail

    payload_hash = approve(environment, "PLAN-0001")

    with environment.data_session_factory() as session:
        with pytest.raises(LegacyPlanFormatError):
            apply_approved_decision_plan(
                session=session,
                plan_id="PLAN-0001",
                approval_id="APR-0001",
                approved_payload_hash=payload_hash,
                applied_at=environment.clock(),
            )
        session.rollback()

    servers = create_segregated_servers(
        environment.data_session_factory, clock=environment.clock
    )

    async with Client(servers.apply) as client:
        result = await client.call_tool(
            "apply_approved_decision_plan",
            {
                "plan_id": "PLAN-0001",
                "approval_id": "APR-0001",
                "approved_payload_hash": payload_hash,
            },
        )

    assert result.is_error is True
    error = result.content[0]
    assert isinstance(error, TextContent)
    assert "previous format" in error.text

    with environment.data_session_factory() as session:
        plan = session.get(DecisionPlan, "PLAN-0001")
        assert plan is not None
        assert plan.status is DecisionPlanStatus.FAILED
        assert session.scalar(select(ExceptionEntry)) is None


def test_lists_link_an_entry_only_to_the_exact_quotation(
    tmp_path: Path,
) -> None:
    """Without an applied plan quoting the same text, the entry is old."""
    environment = create_console_environment(tmp_path)
    seed(environment)

    with environment.data_session_factory() as session:
        session.add(
            ExceptionEntry(
                id="EXC-0001",
                customer_id="CUS-0001",
                indicator_id="IOC-0002",
                reason=LEGACY_REASON,
                valid_from=START_TIME - timedelta(days=1),
                valid_until=START_TIME + timedelta(days=29),
                active=True,
                source_request_id="REQ-0001",
            )
        )
        session.commit()

    text = analyst_client(environment).get("/lists").text

    assert (
        "Motivazione registrata (formato precedente, non è una citazione "
        "del cliente)"
    ) in text
    assert "Motivazione del cliente (da" not in text
    assert LEGACY_REASON in text


def test_first_confirmation_shows_the_quotation_from_the_database(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    seed(environment)
    describe = create_plan_confirmation_context(
        environment.data_session_factory
    )

    lines = describe("create_decision_plan", decisions_arguments())

    assert f"  Motivazione del cliente (da MSG-0001): «{QUOTATION}»" in lines

    with_reason = describe(
        "create_decision_plan", decisions_arguments(reason=LEGACY_REASON)
    )
    assert any("campo reason" in line for line in with_reason)

    not_cited = decisions_arguments()
    decisions = not_cited["decisions"]
    assert isinstance(decisions, list)
    decisions[1] = {
        "indicator_type": "SHA256",
        "normalized_value": "b" * 64,
        "action": "EXCEPTION",
    }
    assert any(
        "non citato nel messaggio" in line
        for line in describe("create_decision_plan", not_cited)
    )


def test_second_confirmation_reads_the_quotation_from_the_stored_plan(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    seed(environment)

    with environment.data_session_factory() as session:
        result = validate_indicator_decisions(
            session=session,
            message_id="MSG-0001",
            request_id="REQ-0001",
            decisions=[
                CustomerIndicatorDecision(
                    indicator=Indicator(IndicatorType.SHA256, SHA),
                    action=CustomerDecisionAction.EXCEPTION,
                )
            ],
            at_time=environment.clock(),
        )
        details = create_decision_plan(
            session=session,
            plan_id="PLAN-0001",
            message_id="MSG-0001",
            validation_result=result,
            created_at=environment.clock(),
        )
        session.commit()

    lines = create_plan_confirmation_context(environment.data_session_factory)(
        "apply_approved_decision_plan",
        {
            "plan_id": "PLAN-0001",
            "approval_id": "APR-0001",
            "approved_payload_hash": details.payload_hash,
        },
    )

    assert f"  Motivazione del cliente (da MSG-0001): «{QUOTATION}»" in lines
