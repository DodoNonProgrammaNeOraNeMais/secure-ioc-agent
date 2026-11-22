"""Automatic closure of a request once every indicator has a decision.

The application of a plan closes its request, in the same transaction,
when every indicator of the request has an applied block or exception,
counting all the applied plans of the request. One indicator still
pending, or without any decision, keeps the request open.
"""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.approval_service import record_plan_approval
from secure_ioc_agent.backend.database import create_sqlite_engine
from secure_ioc_agent.backend.decision_plan_service import create_decision_plan
from secure_ioc_agent.backend.decision_validation import (
    CustomerDecisionAction,
    CustomerIndicatorDecision,
    validate_indicator_decisions,
)
from secure_ioc_agent.backend.message_eligibility import (
    MessageEligibilityError,
    require_message_eligible_for_plan,
)
from secure_ioc_agent.backend.models import (
    Base,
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
    PlanApplicationResult,
    apply_approved_decision_plan,
)
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType

NOW = datetime(2026, 11, 20, 9, 0, tzinfo=UTC)
IP_A = Indicator(IndicatorType.IPV4, "203.0.113.18")
IP_B = Indicator(IndicatorType.IPV4, "203.0.113.19")
SHA = Indicator(IndicatorType.SHA256, "a" * 64)


def _session(status: ValidationRequestStatus = ValidationRequestStatus.AWAITING_RESPONSE) -> Session:
    engine = create_sqlite_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    customer = Customer(id="CUS-0001", name="Resegone Retail S.r.l.", status=CustomerStatus.ACTIVE)
    request = ValidationRequest(id="REQ-0001", customer=customer, status=status)
    contact = CustomerContact(
        id="CON-0001",
        customer=customer,
        display_email="security@resegoneretail.example",
        normalized_email="security@resegoneretail.example",
        is_authorized=True,
        valid_from=NOW - timedelta(days=30),
    )

    for number, indicator in enumerate((IP_A, IP_B, SHA), start=1):
        request.indicator_links.append(
            RequestIndicator(
                indicator=IndicatorRecord.from_indicator(f"IOC-{number:04d}", indicator),
                proposed_action=ProposedAction.BLOCK,
            )
        )

    first = ReceivedMessage(
        id="MSG-0001",
        validation_request=request,
        sender="security@resegoneretail.example",
        subject="Re: Richiesta di validazione IOC REQ-0001",
        body_text=(
            f"Bloccare {IP_A.value}. Per {IP_B.value} attendete una nostra "
            f"verifica. Eccezione per {SHA.value}, è il nostro agente di inventario."
        ),
        source_hash="e" * 64,
        received_at=NOW - timedelta(hours=2),
        processing_status=MessageProcessingStatus.RECEIVED,
    )
    second = ReceivedMessage(
        id="MSG-0002",
        validation_request=request,
        sender="security@resegoneretail.example",
        subject="Re: Richiesta di validazione IOC REQ-0001",
        body_text=f"Verifica conclusa: bloccate anche {IP_B.value}.",
        source_hash="f" * 64,
        received_at=NOW - timedelta(hours=1),
        processing_status=MessageProcessingStatus.RECEIVED,
    )
    session = Session(engine)
    session.add_all([contact, first, second])
    session.commit()
    return session


def _apply(
    session: Session,
    plan_id: str,
    message_id: str,
    decisions: list[CustomerIndicatorDecision],
    at_time: datetime,
) -> PlanApplicationResult:
    validation = validate_indicator_decisions(
        session=session,
        message_id=message_id,
        request_id="REQ-0001",
        decisions=decisions,
        at_time=at_time,
    )
    details = create_decision_plan(
        session=session,
        plan_id=plan_id,
        message_id=message_id,
        validation_result=validation,
        created_at=at_time,
    )
    session.commit()
    approval_id = plan_id.replace("PLAN", "APR")
    record_plan_approval(
        session=session,
        approval_id=approval_id,
        plan_id=plan_id,
        approved_payload_hash=details.payload_hash,
        operator_id="OP-0001",
        decision="APPROVA",
        decided_at=at_time,
    )
    session.commit()

    return apply_approved_decision_plan(
        session=session,
        plan_id=plan_id,
        approval_id=approval_id,
        approved_payload_hash=details.payload_hash,
        applied_at=at_time + timedelta(seconds=30),
    )


def _decision(indicator: Indicator, action: CustomerDecisionAction) -> CustomerIndicatorDecision:
    return CustomerIndicatorDecision(indicator=indicator, action=action)


def _status(session: Session) -> ValidationRequestStatus:
    request = session.get(ValidationRequest, "REQ-0001")
    assert request is not None
    session.refresh(request)
    return request.status


BLOCK = CustomerDecisionAction.BLOCK
EXCEPTION = CustomerDecisionAction.EXCEPTION
PENDING = CustomerDecisionAction.PENDING


@pytest.mark.parametrize(
    "status",
    [ValidationRequestStatus.AWAITING_RESPONSE, ValidationRequestStatus.SENT],
)
def test_request_closes_when_every_indicator_is_decided(status: ValidationRequestStatus) -> None:
    session = _session(status)

    result = _apply(
        session,
        "PLAN-0001",
        "MSG-0001",
        [_decision(IP_A, BLOCK), _decision(IP_B, BLOCK), _decision(SHA, EXCEPTION)],
        NOW,
    )

    assert result.request_status == "CLOSED"
    assert result.request_closed is True
    session.commit()
    assert _status(session) is ValidationRequestStatus.CLOSED


def test_closure_belongs_to_the_application_transaction() -> None:
    session = _session()

    _apply(
        session,
        "PLAN-0001",
        "MSG-0001",
        [_decision(IP_A, BLOCK), _decision(IP_B, BLOCK), _decision(SHA, EXCEPTION)],
        NOW,
    )
    session.rollback()

    assert _status(session) is ValidationRequestStatus.AWAITING_RESPONSE


def test_one_pending_indicator_keeps_the_request_open() -> None:
    session = _session()

    result = _apply(
        session,
        "PLAN-0001",
        "MSG-0001",
        [_decision(IP_A, BLOCK), _decision(IP_B, PENDING), _decision(SHA, EXCEPTION)],
        NOW,
    )
    session.commit()

    assert result.request_status == "AWAITING_RESPONSE"
    assert result.request_closed is False
    assert _status(session) is ValidationRequestStatus.AWAITING_RESPONSE


def test_decisions_on_two_plans_close_only_after_the_second() -> None:
    session = _session()

    first = _apply(
        session,
        "PLAN-0001",
        "MSG-0001",
        [_decision(IP_A, BLOCK), _decision(SHA, EXCEPTION)],
        NOW,
    )
    session.commit()

    assert first.request_closed is False
    assert _status(session) is ValidationRequestStatus.AWAITING_RESPONSE

    second = _apply(
        session,
        "PLAN-0002",
        "MSG-0002",
        [_decision(IP_B, BLOCK)],
        NOW + timedelta(minutes=10),
    )
    session.commit()

    assert second.request_closed is True
    assert second.request_status == "CLOSED"
    assert _status(session) is ValidationRequestStatus.CLOSED


def test_a_closed_request_accepts_no_new_plan() -> None:
    session = _session()
    _apply(
        session,
        "PLAN-0001",
        "MSG-0001",
        [_decision(IP_A, BLOCK), _decision(IP_B, BLOCK), _decision(SHA, EXCEPTION)],
        NOW,
    )
    session.commit()

    with pytest.raises(MessageEligibilityError, match="not open.*CLOSED"):
        require_message_eligible_for_plan(
            session=session,
            message_id="MSG-0002",
            request_id="REQ-0001",
            indicators=(IP_B,),
        )


def test_a_plan_applied_in_the_previous_format_still_counts() -> None:
    session = _session()
    _apply(session, "PLAN-0001", "MSG-0001", [_decision(IP_A, BLOCK), _decision(SHA, EXCEPTION)], NOW)
    session.commit()

    # An earlier format kept a model-written reason in each operation.
    from secure_ioc_agent.backend.decision_plans import DecisionPlan

    plan = session.get(DecisionPlan, "PLAN-0001")
    assert plan is not None
    plan.payload_json = plan.payload_json.replace('"action"', '"reason": "x", "action"')
    session.commit()

    second = _apply(session, "PLAN-0002", "MSG-0002", [_decision(IP_B, BLOCK)], NOW + timedelta(minutes=10))

    assert second.request_closed is True
