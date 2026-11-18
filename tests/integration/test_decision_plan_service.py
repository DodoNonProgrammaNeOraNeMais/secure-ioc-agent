import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.database import create_sqlite_engine
from secure_ioc_agent.backend.decision_plan_service import (
    DecisionPlanError,
    PlanOperationAction,
    create_decision_plan,
    verify_decision_plan_integrity,
)
from secure_ioc_agent.backend.decision_plans import (
    DecisionPlan,
    DecisionPlanStatus,
)
from secure_ioc_agent.backend.decision_validation import (
    CustomerDecisionAction,
    CustomerIndicatorDecision,
    DecisionValidationResult,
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
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType


def create_test_context() -> tuple[
    Session,
    Engine,
    datetime,
    Indicator,
    Indicator,
]:
    engine = create_sqlite_engine(
        "sqlite+pysqlite:///:memory:"
    )
    Base.metadata.create_all(engine)

    created_at = datetime(
        2026,
        11,
        8,
        12,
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
        received_at=created_at,
        processing_status=MessageProcessingStatus.RECEIVED,
    )

    session = Session(engine)
    session.add(message)
    session.commit()

    return (
        session,
        engine,
        created_at,
        ipv4_indicator,
        sha256_indicator,
    )


def close_test_context(
    session: Session,
    engine: Engine,
) -> None:
    session.close()
    engine.dispose()


def create_valid_validation_result(
    session: Session,
    created_at: datetime,
    ipv4_indicator: Indicator,
    sha256_indicator: Indicator,
) -> DecisionValidationResult:
    return validate_indicator_decisions(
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
        at_time=created_at,
    )


def test_creates_immutable_plan_with_block_and_exception() -> None:
    (
        session,
        engine,
        created_at,
        ipv4_indicator,
        sha256_indicator,
    ) = create_test_context()

    validation_result = create_valid_validation_result(
        session,
        created_at,
        ipv4_indicator,
        sha256_indicator,
    )

    plan_details = create_decision_plan(
        session=session,
        plan_id="PLAN-0001",
        message_id="MSG-0001",
        validation_result=validation_result,
        created_at=created_at,
    )
    session.commit()

    assert plan_details.status is (
        DecisionPlanStatus.AWAITING_APPROVAL
    )
    assert plan_details.request_version == 1
    assert len(plan_details.operations) == 2
    assert plan_details.operations[0].action is (
        PlanOperationAction.ADD_TO_BLOCKLIST
    )
    assert plan_details.operations[1].action is (
        PlanOperationAction.ADD_TO_EXCEPTION_LIST
    )
    assert plan_details.operations[1].valid_until == (
        created_at + timedelta(days=30)
    )
    assert plan_details.operations[0].customer_statement is None
    statement = plan_details.operations[1].customer_statement
    assert statement is not None
    assert statement.message_id == "MSG-0001"
    assert statement.text == f"Eccezione per {'a' * 64}."
    assert len(plan_details.payload_hash) == 64
    payload = json.loads(plan_details.payload_json)
    assert payload["operations"][1]["customer_statement"] == {
        "message_id": "MSG-0001",
        "text": f"Eccezione per {'a' * 64}.",
    }
    assert payload["operations"][0]["customer_statement"] is None
    assert all("reason" not in item for item in payload["operations"])

    stored_plan = session.get(
        DecisionPlan,
        "PLAN-0001",
    )
    assert stored_plan is not None
    assert verify_decision_plan_integrity(stored_plan) is True

    close_test_context(session, engine)


def test_rejects_validation_with_blocking_errors() -> None:
    (
        session,
        engine,
        created_at,
        _,
        _,
    ) = create_test_context()

    unexpected_indicator = Indicator(
        indicator_type=IndicatorType.IPV4,
        value="198.51.100.24",
    )

    validation_result = validate_indicator_decisions(
        session=session,
        message_id="MSG-0001",
        request_id="REQ-0001",
        decisions=[
            CustomerIndicatorDecision(
                indicator=unexpected_indicator,
                action=CustomerDecisionAction.BLOCK,
            )
        ],
        at_time=created_at,
    )

    with pytest.raises(
        DecisionPlanError,
        match="blocking errors",
    ):
        create_decision_plan(
            session=session,
            plan_id="PLAN-0001",
            message_id="MSG-0001",
            validation_result=validation_result,
            created_at=created_at,
        )

    close_test_context(session, engine)


def test_rejects_plan_without_effective_operations() -> None:
    (
        session,
        engine,
        created_at,
        ipv4_indicator,
        _,
    ) = create_test_context()

    validation_result = validate_indicator_decisions(
        session=session,
        message_id="MSG-0001",
        request_id="REQ-0001",
        decisions=[
            CustomerIndicatorDecision(
                indicator=ipv4_indicator,
                action=CustomerDecisionAction.PENDING,
            )
        ],
        at_time=created_at,
    )

    with pytest.raises(
        DecisionPlanError,
        match="no effective operations",
    ):
        create_decision_plan(
            session=session,
            plan_id="PLAN-0001",
            message_id="MSG-0001",
            validation_result=validation_result,
            created_at=created_at,
        )

    close_test_context(session, engine)


def test_rejects_message_linked_to_different_request() -> None:
    (
        session,
        engine,
        created_at,
        ipv4_indicator,
        sha256_indicator,
    ) = create_test_context()

    second_customer = Customer(
        id="CUS-0002",
        name="PizzoBadileCamuno S.r.l.",
        status=CustomerStatus.ACTIVE,
    )
    second_request = ValidationRequest(
        id="REQ-0002",
        customer=second_customer,
        status=ValidationRequestStatus.AWAITING_RESPONSE,
    )
    second_message = ReceivedMessage(
        id="MSG-0002",
        validation_request=second_request,
        sender="security@pizzobadilecamuno.example",
        subject="Risposta alla richiesta REQ-0002",
        body_text="Contenuto della risposta.",
        source_hash="e" * 64,
        received_at=created_at,
        processing_status=MessageProcessingStatus.RECEIVED,
    )
    session.add(second_message)
    session.commit()

    validation_result = create_valid_validation_result(
        session,
        created_at,
        ipv4_indicator,
        sha256_indicator,
    )

    with pytest.raises(
        DecisionPlanError,
        match="does not belong",
    ):
        create_decision_plan(
            session=session,
            plan_id="PLAN-0001",
            message_id="MSG-0002",
            validation_result=validation_result,
            created_at=created_at,
        )

    close_test_context(session, engine)


def test_detects_payload_tampering() -> None:
    (
        session,
        engine,
        created_at,
        ipv4_indicator,
        sha256_indicator,
    ) = create_test_context()

    validation_result = create_valid_validation_result(
        session,
        created_at,
        ipv4_indicator,
        sha256_indicator,
    )

    create_decision_plan(
        session=session,
        plan_id="PLAN-0001",
        message_id="MSG-0001",
        validation_result=validation_result,
        created_at=created_at,
    )
    session.commit()

    stored_plan = session.get(
        DecisionPlan,
        "PLAN-0001",
    )
    assert stored_plan is not None

    stored_plan.payload_json = (
        stored_plan.payload_json.replace(
            "203.0.113.18",
            "198.51.100.24",
        )
    )

    assert verify_decision_plan_integrity(stored_plan) is False

    close_test_context(session, engine)


def test_rejects_duplicate_plan_id() -> None:
    (
        session,
        engine,
        created_at,
        ipv4_indicator,
        sha256_indicator,
    ) = create_test_context()

    validation_result = create_valid_validation_result(
        session,
        created_at,
        ipv4_indicator,
        sha256_indicator,
    )

    create_decision_plan(
        session=session,
        plan_id="PLAN-0001",
        message_id="MSG-0001",
        validation_result=validation_result,
        created_at=created_at,
    )
    session.commit()

    with pytest.raises(
        DecisionPlanError,
        match="already exists",
    ):
        create_decision_plan(
            session=session,
            plan_id="PLAN-0001",
            message_id="MSG-0001",
            validation_result=validation_result,
            created_at=created_at,
        )

    close_test_context(session, engine)


def test_rejects_exception_for_an_indicator_the_message_does_not_cite() -> None:
    """Without the customer's words there is no request and no motivation.

    The validation already marks the exception as not requested (the
    indicator is not cited, so its intent is UNCLEAR); the plan service
    reports why.
    """
    (
        session,
        engine,
        created_at,
        ipv4_indicator,
        sha256_indicator,
    ) = create_test_context()
    message = session.get(ReceivedMessage, "MSG-0001")
    assert message is not None
    message.body_text = "Bloccare 203.0.113.18."
    session.commit()

    validation_result = create_valid_validation_result(
        session,
        created_at,
        ipv4_indicator,
        sha256_indicator,
    )

    with pytest.raises(
        DecisionPlanError,
        match=(
            "blocking errors: SHA256 a{64}: Exception not requested by the "
            "customer for SHA256 a{64}: customer intent UNCLEAR"
        ),
    ):
        create_decision_plan(
            session=session,
            plan_id="PLAN-0001",
            message_id="MSG-0001",
            validation_result=validation_result,
            created_at=created_at,
        )

    close_test_context(session, engine)
