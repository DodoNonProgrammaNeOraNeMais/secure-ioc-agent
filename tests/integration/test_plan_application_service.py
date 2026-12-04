from datetime import UTC, datetime, timedelta

import pytest
from db_support import close_test_context
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

import secure_ioc_agent.backend.plan_application_service as application_service
from secure_ioc_agent.backend.approval_service import (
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
from secure_ioc_agent.backend.plan_application_service import (
    apply_approved_decision_plan,
)
from secure_ioc_agent.backend.plan_approvals import (
    PlanApproval,
    PlanApprovalStatus,
)
from secure_ioc_agent.backend.plan_operations import ParsedPlanOperation, PlanApplicationError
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
        message_id="MSG-0001",
        request_id="REQ-0001",
        decisions=[
            CustomerIndicatorDecision(
                indicator=ipv4_indicator,
                action=CustomerDecisionAction.BLOCK,
            ),
            CustomerIndicatorDecision(
                indicator=sha256_indicator,
                action=CustomerDecisionAction.EXCEPTION,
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


def test_atomically_applies_block_and_exception_operations() -> None:
    session, engine, current_time, plan = create_test_context()

    result = apply_approved_decision_plan(
        session=session,
        plan_id=plan.id,
        approval_id="APR-0001",
        approved_payload_hash=plan.payload_hash,
        applied_at=current_time + timedelta(seconds=30),
    )
    session.commit()

    assert len(result.operations) == 2
    assert result.new_request_version == 2

    block_count = session.scalar(
        select(func.count()).select_from(BlocklistEntry)
    )
    exception_count = session.scalar(
        select(func.count()).select_from(ExceptionEntry)
    )

    assert block_count == 1
    assert exception_count == 1

    stored_plan = session.get(
        DecisionPlan,
        "PLAN-0001",
    )
    approval = session.get(
        PlanApproval,
        "APR-0001",
    )
    validation_request = session.get(
        ValidationRequest,
        "REQ-0001",
    )
    message = session.get(
        ReceivedMessage,
        "MSG-0001",
    )

    assert stored_plan is not None
    assert approval is not None
    assert validation_request is not None
    assert message is not None

    assert stored_plan.status is DecisionPlanStatus.APPLIED
    assert approval.status is PlanApprovalStatus.USED
    assert validation_request.version == 2
    assert message.processing_status is (
        MessageProcessingStatus.PROCESSED
    )

    close_test_context(session, engine)


def test_rejects_stale_request_version_without_writes() -> None:
    session, engine, current_time, plan = create_test_context()

    validation_request = session.get(
        ValidationRequest,
        "REQ-0001",
    )
    assert validation_request is not None

    validation_request.version = 2
    session.commit()

    with pytest.raises(
        PlanApplicationError,
        match="version has changed",
    ):
        apply_approved_decision_plan(
            session=session,
            plan_id=plan.id,
            approval_id="APR-0001",
            approved_payload_hash=plan.payload_hash,
            applied_at=current_time + timedelta(seconds=30),
        )

    session.rollback()

    assert session.scalar(
        select(func.count()).select_from(BlocklistEntry)
    ) == 0
    assert session.scalar(
        select(func.count()).select_from(ExceptionEntry)
    ) == 0

    approval = session.get(
        PlanApproval,
        "APR-0001",
    )
    assert approval is not None
    assert approval.status is PlanApprovalStatus.GRANTED

    close_test_context(session, engine)


def test_rejects_conflicting_list_state_without_partial_writes() -> None:
    session, engine, current_time, plan = create_test_context()

    session.add(
        ExceptionEntry(
            id="EXC-EXISTING",
            customer_id="CUS-0001",
            indicator_id="IOC-0001",
            reason="Eccezione già presente",
            valid_from=current_time - timedelta(days=1),
            valid_until=current_time + timedelta(days=10),
            active=True,
            source_request_id="REQ-0001",
            created_at=current_time - timedelta(days=1),
        )
    )
    session.commit()

    with pytest.raises(
        PlanApplicationError,
        match="active exception",
    ):
        apply_approved_decision_plan(
            session=session,
            plan_id=plan.id,
            approval_id="APR-0001",
            approved_payload_hash=plan.payload_hash,
            applied_at=current_time + timedelta(seconds=30),
        )

    session.rollback()

    assert session.scalar(
        select(func.count()).select_from(BlocklistEntry)
    ) == 0
    assert session.scalar(
        select(func.count()).select_from(ExceptionEntry)
    ) == 1

    approval = session.get(
        PlanApproval,
        "APR-0001",
    )
    assert approval is not None
    assert approval.status is PlanApprovalStatus.GRANTED

    close_test_context(session, engine)


def test_rejects_expired_approval_without_writes() -> None:
    session, engine, current_time, plan = create_test_context()

    with pytest.raises(
        ValueError,
        match="has expired",
    ):
        apply_approved_decision_plan(
            session=session,
            plan_id=plan.id,
            approval_id="APR-0001",
            approved_payload_hash=plan.payload_hash,
            applied_at=current_time + timedelta(seconds=300),
        )

    session.rollback()

    assert session.scalar(
        select(func.count()).select_from(BlocklistEntry)
    ) == 0
    assert session.scalar(
        select(func.count()).select_from(ExceptionEntry)
    ) == 0

    close_test_context(session, engine)


def test_rejects_reapplication_of_applied_plan() -> None:
    session, engine, current_time, plan = create_test_context()

    apply_approved_decision_plan(
        session=session,
        plan_id=plan.id,
        approval_id="APR-0001",
        approved_payload_hash=plan.payload_hash,
        applied_at=current_time + timedelta(seconds=30),
    )
    session.commit()

    with pytest.raises(
        PlanApplicationError,
        match="not approved",
    ):
        apply_approved_decision_plan(
            session=session,
            plan_id=plan.id,
            approval_id="APR-0001",
            approved_payload_hash=plan.payload_hash,
            applied_at=current_time + timedelta(seconds=60),
        )

    close_test_context(session, engine)


def test_rejects_tampered_payload_without_writes() -> None:
    session, engine, current_time, plan = create_test_context()

    plan.payload_json = plan.payload_json.replace(
        "203.0.113.18",
        "198.51.100.24",
    )
    session.flush()

    with pytest.raises(
        PlanApplicationError,
        match="integrity check failed",
    ):
        apply_approved_decision_plan(
            session=session,
            plan_id=plan.id,
            approval_id="APR-0001",
            approved_payload_hash=plan.payload_hash,
            applied_at=current_time + timedelta(seconds=30),
        )

    session.rollback()

    assert session.scalar(
        select(func.count()).select_from(BlocklistEntry)
    ) == 0
    assert session.scalar(
        select(func.count()).select_from(ExceptionEntry)
    ) == 0

    close_test_context(session, engine)

def test_renews_expired_exception_and_closes_previous_entry() -> None:
    session, engine, current_time, plan = create_test_context()

    session.add(
        ExceptionEntry(
            id="EXC-EXPIRED",
            customer_id="CUS-0001",
            indicator_id="IOC-0002",
            reason="Eccezione precedente scaduta",
            valid_from=current_time - timedelta(days=60),
            valid_until=current_time - timedelta(days=30),
            active=True,
            source_request_id="REQ-0001",
            created_at=current_time - timedelta(days=60),
        )
    )
    session.commit()

    applied_at = current_time + timedelta(seconds=30)

    apply_approved_decision_plan(
        session=session,
        plan_id=plan.id,
        approval_id="APR-0001",
        approved_payload_hash=plan.payload_hash,
        applied_at=applied_at,
    )
    session.commit()

    previous_entry = session.get(
        ExceptionEntry,
        "EXC-EXPIRED",
    )
    assert previous_entry is not None
    assert previous_entry.active is False
    assert previous_entry.deactivated_at is not None

    active_entries = session.scalars(
        select(ExceptionEntry).where(
            ExceptionEntry.indicator_id == "IOC-0002",
            ExceptionEntry.active.is_(True),
        )
    ).all()
    assert len(active_entries) == 1
    assert active_entries[0].id != "EXC-EXPIRED"

    close_test_context(session, engine)


def test_blocking_closes_expired_exception_on_same_indicator() -> None:
    session, engine, current_time, plan = create_test_context()

    session.add(
        ExceptionEntry(
            id="EXC-OLD-IP",
            customer_id="CUS-0001",
            indicator_id="IOC-0001",
            reason="Eccezione scaduta sull'indirizzo",
            valid_from=current_time - timedelta(days=60),
            valid_until=current_time - timedelta(days=30),
            active=True,
            source_request_id="REQ-0001",
            created_at=current_time - timedelta(days=60),
        )
    )
    session.commit()

    apply_approved_decision_plan(
        session=session,
        plan_id=plan.id,
        approval_id="APR-0001",
        approved_payload_hash=plan.payload_hash,
        applied_at=current_time + timedelta(seconds=30),
    )
    session.commit()

    old_entry = session.get(
        ExceptionEntry,
        "EXC-OLD-IP",
    )
    assert old_entry is not None
    assert old_entry.active is False

    close_test_context(session, engine)


def create_applied_plan_context() -> tuple[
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
        message_id="MSG-0001",
        request_id="REQ-0001",
        decisions=[
            CustomerIndicatorDecision(
                indicator=ipv4_indicator,
                action=CustomerDecisionAction.BLOCK,
            ),
            CustomerIndicatorDecision(
                indicator=sha256_indicator,
                action=CustomerDecisionAction.EXCEPTION,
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
    session, engine, current_time, plan = create_applied_plan_context()

    original_persist_operation = (
        application_service._persist_operation
    )
    invocation_count = 0

    def fail_on_second_operation(
        session: Session,
        plan: DecisionPlan,
        operation: ParsedPlanOperation,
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
