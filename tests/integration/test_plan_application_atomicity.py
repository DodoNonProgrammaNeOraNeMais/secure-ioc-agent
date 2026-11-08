from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

import secure_ioc_agent.backend.plan_application_service as application_service
from secure_ioc_agent.backend.approval_service import record_plan_approval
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
    PlanApproval,
    PlanApprovalStatus,
)
from secure_ioc_agent.backend.security_lists import (
    BlocklistEntry,
    ExceptionEntry,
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
        13,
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

    ipv4_indicator = Indicator(
        indicator_type=IndicatorType.IPV4,
        value="203.0.113.18",
    )
    sha256_indicator = Indicator(
        indicator_type=IndicatorType.SHA256,
        value="A" * 64,
    )

    ipv4_record = IndicatorRecord.from_indicator(
        record_id="IOC-0001",
        indicator=ipv4_indicator,
    )
    sha256_record = IndicatorRecord.from_indicator(
        record_id="IOC-0002",
        indicator=sha256_indicator,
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

    message = ReceivedMessage(
        id="MSG-0001",
        validation_request=validation_request,
        sender="security@resegoneretail.example",
        subject="Risposta alla richiesta REQ-0001",
        body_text=(
            "Bloccare 203.0.113.18. "
            f"Eccezione per {'a' * 64}."
        ),
        source_hash="f" * 64,
        received_at=current_time,
        processing_status=MessageProcessingStatus.RECEIVED,
    )

    session = Session(engine)
    session.add(message)
    session.commit()

    validation_result = validate_indicator_decisions(
        session=session,
        request_id="REQ-0001",
        decisions=[
            CustomerIndicatorDecision(
                indicator=ipv4_indicator,
                action=CustomerDecisionAction.BLOCK,
            ),
            CustomerIndicatorDecision(
                indicator=sha256_indicator,
                action=CustomerDecisionAction.EXCEPTION,
                reason="Servizio autorizzato del cliente",
            ),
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

    return session, engine, current_time, plan


def test_rollback_restores_all_state_after_post_consumption_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session, engine, current_time, plan = create_test_context()

    original_persist_operation = (
        application_service._persist_operation
    )
    invocation_count = 0

    def fail_on_second_operation(
        session: Session,
        plan: DecisionPlan,
        operation: application_service.ParsedPlanOperation,
        indicator: IndicatorRecord,
        applied_at: datetime,
    ) -> application_service.AppliedOperationDetails:
        nonlocal invocation_count
        invocation_count += 1

        if invocation_count == 2:
            raise RuntimeError(
                "Simulated failure after approval consumption"
            )

        return original_persist_operation(
            session=session,
            plan=plan,
            operation=operation,
            indicator=indicator,
            applied_at=applied_at,
        )

    monkeypatch.setattr(
        application_service,
        "_persist_operation",
        fail_on_second_operation,
    )

    with pytest.raises(
        RuntimeError,
        match="Simulated failure",
    ):
        application_service.apply_approved_decision_plan(
            session=session,
            plan_id=plan.id,
            approval_id="APR-0001",
            approved_payload_hash=plan.payload_hash,
            applied_at=(
                current_time + timedelta(seconds=30)
            ),
        )

    session.rollback()
    session.expire_all()

    approval = session.get(
        PlanApproval,
        "APR-0001",
    )
    stored_plan = session.get(
        DecisionPlan,
        "PLAN-0001",
    )
    validation_request = session.get(
        ValidationRequest,
        "REQ-0001",
    )
    message = session.get(
        ReceivedMessage,
        "MSG-0001",
    )

    assert approval is not None
    assert stored_plan is not None
    assert validation_request is not None
    assert message is not None

    assert approval.status is PlanApprovalStatus.GRANTED
    assert approval.used_at is None
    assert stored_plan.status is DecisionPlanStatus.APPROVED
    assert stored_plan.applied_at is None
    assert validation_request.version == 1
    assert message.processing_status is (
        MessageProcessingStatus.RECEIVED
    )

    block_count = session.scalar(
        select(func.count()).select_from(BlocklistEntry)
    )
    exception_count = session.scalar(
        select(func.count()).select_from(ExceptionEntry)
    )

    assert block_count == 0
    assert exception_count == 0

    session.close()
    engine.dispose()