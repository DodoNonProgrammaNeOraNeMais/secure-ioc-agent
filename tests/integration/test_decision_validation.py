from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.database import create_sqlite_engine
from secure_ioc_agent.backend.decision_validation import (
    CustomerDecisionAction,
    CustomerIndicatorDecision,
    DecisionValidationError,
    DecisionValidationStatus,
    validate_indicator_decisions,
)
from secure_ioc_agent.backend.models import (
    Base,
    Customer,
    CustomerStatus,
    IndicatorRecord,
    ProposedAction,
    ReceivedMessage,
    RequestIndicator,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.security_lists import (
    BlocklistEntry,
    ExceptionEntry,
)
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType

# The customer explicitly asks an exception for both indicators, so the
# existing-list rules below are reached for EXCEPTION decisions too.
EXCEPTION_REQUEST_BODY = (
    "Per 203.0.113.18 vi chiediamo un'eccezione.\n\n"
    f"Per il file {'a' * 64} vi chiediamo un'eccezione."
)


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

    current_time = datetime(
        2026,
        11,
        8,
        11,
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
        value="a" * 64,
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

    session = Session(engine)
    session.add(validation_request)
    session.add(
        ReceivedMessage(
            id="MSG-0001",
            request_id="REQ-0001",
            sender="it@resegone.example",
            subject="Re: REQ-0001",
            body_text=EXCEPTION_REQUEST_BODY,
            source_hash="b" * 64,
            received_at=current_time,
        )
    )
    session.commit()

    return (
        session,
        engine,
        current_time,
        ipv4_indicator,
        sha256_indicator,
    )


def close_test_context(
    session: Session,
    engine: Engine,
) -> None:
    session.close()
    engine.dispose()


def test_accepts_valid_block_and_exception_decisions() -> None:
    (
        session,
        engine,
        current_time,
        ipv4_indicator,
        sha256_indicator,
    ) = create_test_context()

    result = validate_indicator_decisions(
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

    assert result.has_blocking_errors is False
    assert tuple(
        decision.status
        for decision in result.decisions
    ) == (
        DecisionValidationStatus.VALID,
        DecisionValidationStatus.VALID,
    )

    close_test_context(session, engine)


def test_rejects_unexpected_indicator() -> None:
    session, engine, current_time, _, _ = create_test_context()

    unexpected_indicator = Indicator(
        indicator_type=IndicatorType.IPV4,
        value="198.51.100.24",
    )

    result = validate_indicator_decisions(
        session=session,
        message_id="MSG-0001",
        request_id="REQ-0001",
        decisions=[
            CustomerIndicatorDecision(
                indicator=unexpected_indicator,
                action=CustomerDecisionAction.BLOCK,
            )
        ],
        at_time=current_time,
    )

    assert result.has_blocking_errors is True
    assert result.decisions[0].status is (
        DecisionValidationStatus.UNEXPECTED_INDICATOR
    )

    close_test_context(session, engine)


def test_treats_pending_as_non_writing_decision() -> None:
    (
        session,
        engine,
        current_time,
        ipv4_indicator,
        _,
    ) = create_test_context()

    result = validate_indicator_decisions(
        session=session,
        message_id="MSG-0001",
        request_id="REQ-0001",
        decisions=[
            CustomerIndicatorDecision(
                indicator=ipv4_indicator,
                action=CustomerDecisionAction.PENDING,
            )
        ],
        at_time=current_time,
    )

    assert result.has_blocking_errors is False
    assert result.decisions[0].status is (
        DecisionValidationStatus.PENDING
    )

    close_test_context(session, engine)


def test_exception_needs_no_model_reason() -> None:
    """The motivation is quoted later by the plan service, never written."""
    (
        session,
        engine,
        current_time,
        ipv4_indicator,
        _,
    ) = create_test_context()

    result = validate_indicator_decisions(
        session=session,
        message_id="MSG-0001",
        request_id="REQ-0001",
        decisions=[
            CustomerIndicatorDecision(
                indicator=ipv4_indicator,
                action=CustomerDecisionAction.EXCEPTION,
            )
        ],
        at_time=current_time,
    )

    assert result.has_blocking_errors is False
    assert result.decisions[0].status is DecisionValidationStatus.VALID
    assert not hasattr(result.decisions[0], "reason")

    close_test_context(session, engine)


def test_rejects_conflicting_decisions_for_same_indicator() -> None:
    (
        session,
        engine,
        current_time,
        ipv4_indicator,
        _,
    ) = create_test_context()

    result = validate_indicator_decisions(
        session=session,
        message_id="MSG-0001",
        request_id="REQ-0001",
        decisions=[
            CustomerIndicatorDecision(
                indicator=ipv4_indicator,
                action=CustomerDecisionAction.BLOCK,
            ),
            CustomerIndicatorDecision(
                indicator=ipv4_indicator,
                action=CustomerDecisionAction.EXCEPTION,
            ),
        ],
        at_time=current_time,
    )

    assert result.has_blocking_errors is True
    assert all(
        decision.status
        is DecisionValidationStatus.CONFLICTING_DECISION
        for decision in result.decisions
    )

    close_test_context(session, engine)


def test_rejects_duplicate_decisions_for_same_indicator() -> None:
    (
        session,
        engine,
        current_time,
        ipv4_indicator,
        _,
    ) = create_test_context()

    result = validate_indicator_decisions(
        session=session,
        message_id="MSG-0001",
        request_id="REQ-0001",
        decisions=[
            CustomerIndicatorDecision(
                indicator=ipv4_indicator,
                action=CustomerDecisionAction.BLOCK,
            ),
            CustomerIndicatorDecision(
                indicator=ipv4_indicator,
                action=CustomerDecisionAction.BLOCK,
            ),
        ],
        at_time=current_time,
    )

    assert result.has_blocking_errors is True
    assert all(
        decision.status
        is DecisionValidationStatus.DUPLICATE_DECISION
        for decision in result.decisions
    )

    close_test_context(session, engine)


@pytest.mark.parametrize(
    (
        "existing_list",
        "requested_action",
        "expected_status",
    ),
    [
        (
            "blocklist",
            CustomerDecisionAction.BLOCK,
            DecisionValidationStatus.ALREADY_BLOCKED,
        ),
        (
            "blocklist",
            CustomerDecisionAction.EXCEPTION,
            DecisionValidationStatus.EXCEPTION_CONFLICTS_WITH_BLOCKLIST,
        ),
        (
            "exception",
            CustomerDecisionAction.EXCEPTION,
            DecisionValidationStatus.ALREADY_EXCEPTED,
        ),
        (
            "exception",
            CustomerDecisionAction.BLOCK,
            DecisionValidationStatus.BLOCK_CONFLICTS_WITH_EXCEPTION,
        ),
    ],
)
def test_validates_decisions_against_existing_lists(
    existing_list: str,
    requested_action: CustomerDecisionAction,
    expected_status: DecisionValidationStatus,
) -> None:
    (
        session,
        engine,
        current_time,
        ipv4_indicator,
        _,
    ) = create_test_context()

    if existing_list == "blocklist":
        session.add(
            BlocklistEntry(
                id="BLK-0001",
                customer_id="CUS-0001",
                indicator_id="IOC-0001",
                active=True,
                source_request_id="REQ-0001",
                created_at=current_time,
            )
        )
    else:
        session.add(
            ExceptionEntry(
                id="EXC-0001",
                customer_id="CUS-0001",
                indicator_id="IOC-0001",
                reason="Servizio autorizzato",
                valid_from=current_time - timedelta(days=1),
                valid_until=current_time + timedelta(days=30),
                active=True,
                source_request_id="REQ-0001",
            )
        )

    session.commit()

    result = validate_indicator_decisions(
        session=session,
        message_id="MSG-0001",
        request_id="REQ-0001",
        decisions=[
            CustomerIndicatorDecision(
                indicator=ipv4_indicator,
                action=requested_action,
            )
        ],
        at_time=current_time,
    )

    assert result.decisions[0].status is expected_status

    expected_blocking = expected_status in {
        DecisionValidationStatus.EXCEPTION_CONFLICTS_WITH_BLOCKLIST,
        DecisionValidationStatus.BLOCK_CONFLICTS_WITH_EXCEPTION,
    }
    assert result.has_blocking_errors is expected_blocking

    close_test_context(session, engine)


def test_rejects_unknown_request() -> None:
    session, engine, current_time, ipv4_indicator, _ = (
        create_test_context()
    )

    with pytest.raises(
        DecisionValidationError,
        match="Validation request does not exist",
    ):
        validate_indicator_decisions(
            session=session,
            message_id="MSG-0001",
            request_id="REQ-NOT-FOUND",
            decisions=[
                CustomerIndicatorDecision(
                    indicator=ipv4_indicator,
                    action=CustomerDecisionAction.BLOCK,
                )
            ],
            at_time=current_time,
        )

    close_test_context(session, engine)


@pytest.mark.parametrize(
    "invalid_decisions",
    [
        None,
        "BLOCK",
        [],
        [None],
        [{"action": "BLOCK"}],
    ],
)
def test_rejects_invalid_decision_collection(
    invalid_decisions: object,
) -> None:
    session, engine, current_time, _, _ = create_test_context()

    with pytest.raises(
        (TypeError, DecisionValidationError)
    ):
        validate_indicator_decisions(
            session=session,
            message_id="MSG-0001",
            request_id="REQ-0001",
            decisions=invalid_decisions,
            at_time=current_time,
        )

    close_test_context(session, engine)