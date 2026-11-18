from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.approval_service import (
    APPROVAL_TTL_SECONDS,
    HumanApprovalDecision,
    PlanApprovalError,
    consume_plan_approval,
    record_plan_approval,
)
from secure_ioc_agent.backend.database import create_sqlite_engine
from secure_ioc_agent.backend.decision_plan_service import (
    create_decision_plan,
)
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
    Base,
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
from secure_ioc_agent.backend.plan_approvals import (
    PlanApprovalStatus,
)
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType


def create_test_context() -> tuple[
    Session,
    Engine,
    datetime,
    DecisionPlan,
]:
    engine = create_sqlite_engine(
        "sqlite+pysqlite:///:memory:"
    )
    Base.metadata.create_all(engine)

    current_time = datetime(
        2026,
        11,
        8,
        12,
        30,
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

    session = Session(engine)
    session.add(message)
    session.commit()

    validation_result = validate_indicator_decisions(
        session=session,
        message_id="MSG-0001",
        request_id="REQ-0001",
        decisions=[
            CustomerIndicatorDecision(
                indicator=indicator,
                action=CustomerDecisionAction.BLOCK,
            )
        ],
        at_time=current_time,
    )

    create_decision_plan(
        session=session,
        plan_id="PLAN-0001",
        message_id="MSG-0001",
        validation_result=validation_result,
        created_at=current_time,
    )
    session.commit()

    plan = session.get(
        DecisionPlan,
        "PLAN-0001",
    )
    assert plan is not None

    return session, engine, current_time, plan


def close_test_context(
    session: Session,
    engine: Engine,
) -> None:
    session.close()
    engine.dispose()


def test_records_explicit_approval_with_fixed_ttl() -> None:
    session, engine, current_time, plan = create_test_context()

    details = record_plan_approval(
        session=session,
        approval_id="APR-0001",
        plan_id=plan.id,
        approved_payload_hash=plan.payload_hash,
        operator_id="OP-0001",
        decision=HumanApprovalDecision.APPROVE.value,
        decided_at=current_time,
    )
    session.commit()

    assert APPROVAL_TTL_SECONDS == 300
    assert details.status is PlanApprovalStatus.GRANTED
    assert details.expires_at == (
        current_time + timedelta(seconds=300)
    )

    stored_plan = session.get(
        DecisionPlan,
        "PLAN-0001",
    )
    assert stored_plan is not None
    assert stored_plan.status is DecisionPlanStatus.APPROVED

    close_test_context(session, engine)


def test_records_explicit_denial() -> None:
    session, engine, current_time, plan = create_test_context()

    details = record_plan_approval(
        session=session,
        approval_id="APR-0001",
        plan_id=plan.id,
        approved_payload_hash=plan.payload_hash,
        operator_id="OP-0001",
        decision=HumanApprovalDecision.DENY.value,
        decided_at=current_time,
    )
    session.commit()

    assert details.status is PlanApprovalStatus.DENIED

    stored_plan = session.get(
        DecisionPlan,
        "PLAN-0001",
    )
    assert stored_plan is not None
    assert stored_plan.status is DecisionPlanStatus.DENIED
    assert stored_plan.approved_at is None

    close_test_context(session, engine)


def test_rejects_wrong_payload_hash() -> None:
    session, engine, current_time, plan = create_test_context()

    with pytest.raises(
        PlanApprovalError,
        match="does not match",
    ):
        record_plan_approval(
            session=session,
            approval_id="APR-0001",
            plan_id=plan.id,
            approved_payload_hash="0" * 64,
            operator_id="OP-0001",
            decision="APPROVA",
            decided_at=current_time,
        )

    close_test_context(session, engine)


def test_rejects_tampered_plan() -> None:
    session, engine, current_time, plan = create_test_context()

    plan.payload_json = plan.payload_json.replace(
        "203.0.113.18",
        "198.51.100.24",
    )
    session.flush()

    with pytest.raises(
        PlanApprovalError,
        match="integrity check failed",
    ):
        record_plan_approval(
            session=session,
            approval_id="APR-0001",
            plan_id=plan.id,
            approved_payload_hash=plan.payload_hash,
            operator_id="OP-0001",
            decision="APPROVA",
            decided_at=current_time,
        )

    close_test_context(session, engine)


@pytest.mark.parametrize(
    "invalid_decision",
    [
        None,
        "",
        "SI",
        "YES",
        "APPROVA ",
        " APPROVA",
        "approva",
        "NEGA ",
        " NEGA",
        "nega",
    ],
)
def test_rejects_non_exact_approval_decision(
    invalid_decision: object,
) -> None:
    session, engine, current_time, plan = create_test_context()

    with pytest.raises(
        (TypeError, PlanApprovalError)
    ):
        record_plan_approval(
            session=session,
            approval_id="APR-0001",
            plan_id=plan.id,
            approved_payload_hash=plan.payload_hash,
            operator_id="OP-0001",
            decision=invalid_decision,
            decided_at=current_time,
        )

    close_test_context(session, engine)


def test_consumes_granted_approval_once() -> None:
    session, engine, current_time, plan = create_test_context()

    record_plan_approval(
        session=session,
        approval_id="APR-0001",
        plan_id=plan.id,
        approved_payload_hash=plan.payload_hash,
        operator_id="OP-0001",
        decision="APPROVA",
        decided_at=current_time,
    )
    session.commit()

    details = consume_plan_approval(
        session=session,
        approval_id="APR-0001",
        plan_id=plan.id,
        approved_payload_hash=plan.payload_hash,
        consumed_at=current_time + timedelta(seconds=60),
    )
    session.commit()

    assert details.status is PlanApprovalStatus.USED
    assert details.used_at == (
        current_time + timedelta(seconds=60)
    )

    close_test_context(session, engine)


def test_rejects_reuse_of_consumed_approval() -> None:
    session, engine, current_time, plan = create_test_context()

    record_plan_approval(
        session=session,
        approval_id="APR-0001",
        plan_id=plan.id,
        approved_payload_hash=plan.payload_hash,
        operator_id="OP-0001",
        decision="APPROVA",
        decided_at=current_time,
    )
    session.commit()

    consume_plan_approval(
        session=session,
        approval_id="APR-0001",
        plan_id=plan.id,
        approved_payload_hash=plan.payload_hash,
        consumed_at=current_time + timedelta(seconds=60),
    )
    session.commit()

    with pytest.raises(
        PlanApprovalError,
        match="already used",
    ):
        consume_plan_approval(
            session=session,
            approval_id="APR-0001",
            plan_id=plan.id,
            approved_payload_hash=plan.payload_hash,
            consumed_at=current_time + timedelta(seconds=90),
        )

    close_test_context(session, engine)


def test_rejects_approval_at_exact_expiration_time() -> None:
    session, engine, current_time, plan = create_test_context()

    record_plan_approval(
        session=session,
        approval_id="APR-0001",
        plan_id=plan.id,
        approved_payload_hash=plan.payload_hash,
        operator_id="OP-0001",
        decision="APPROVA",
        decided_at=current_time,
    )
    session.commit()

    with pytest.raises(
        PlanApprovalError,
        match="has expired",
    ):
        consume_plan_approval(
            session=session,
            approval_id="APR-0001",
            plan_id=plan.id,
            approved_payload_hash=plan.payload_hash,
            consumed_at=current_time + timedelta(seconds=300),
        )

    close_test_context(session, engine)


def test_rejects_denied_approval_consumption() -> None:
    session, engine, current_time, plan = create_test_context()

    record_plan_approval(
        session=session,
        approval_id="APR-0001",
        plan_id=plan.id,
        approved_payload_hash=plan.payload_hash,
        operator_id="OP-0001",
        decision="NEGA",
        decided_at=current_time,
    )
    session.commit()

    with pytest.raises(
        PlanApprovalError,
        match="was denied",
    ):
        consume_plan_approval(
            session=session,
            approval_id="APR-0001",
            plan_id=plan.id,
            approved_payload_hash=plan.payload_hash,
            consumed_at=current_time + timedelta(seconds=60),
        )

    close_test_context(session, engine)


def test_rejects_second_decision_for_same_plan() -> None:
    session, engine, current_time, plan = create_test_context()

    record_plan_approval(
        session=session,
        approval_id="APR-0001",
        plan_id=plan.id,
        approved_payload_hash=plan.payload_hash,
        operator_id="OP-0001",
        decision="APPROVA",
        decided_at=current_time,
    )
    session.commit()

    with pytest.raises(
        PlanApprovalError,
        match="not awaiting approval",
    ):
        record_plan_approval(
            session=session,
            approval_id="APR-0002",
            plan_id=plan.id,
            approved_payload_hash=plan.payload_hash,
            operator_id="OP-0001",
            decision="APPROVA",
            decided_at=current_time,
        )

    close_test_context(session, engine)

def test_rejects_approval_of_stale_plan() -> None:
    session, engine, current_time, plan = create_test_context()

    validation_request = session.get(
        ValidationRequest,
        plan.request_id,
    )
    assert validation_request is not None
    validation_request.version += 1
    session.commit()

    with pytest.raises(
        PlanApprovalError,
        match="version has changed",
    ):
        record_plan_approval(
            session=session,
            approval_id="APR-0001",
            plan_id=plan.id,
            approved_payload_hash=plan.payload_hash,
            operator_id="OP-0001",
            decision="APPROVA",
            decided_at=current_time,
        )

    close_test_context(session, engine)
