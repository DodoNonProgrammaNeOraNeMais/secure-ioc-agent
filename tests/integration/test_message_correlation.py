from datetime import UTC, datetime

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.database import create_sqlite_engine
from secure_ioc_agent.backend.message_correlation import (
    MessageCorrelationError,
    correlate_message_indicators,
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


def create_test_context() -> tuple[Session, Engine]:
    engine = create_sqlite_engine(
        "sqlite+pysqlite:///:memory:"
    )
    Base.metadata.create_all(engine)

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

    ipv4_record = IndicatorRecord.from_indicator(
        record_id="IOC-0001",
        indicator=Indicator(
            indicator_type=IndicatorType.IPV4,
            value="203.0.113.18",
        ),
    )
    sha256_record = IndicatorRecord.from_indicator(
        record_id="IOC-0002",
        indicator=Indicator(
            indicator_type=IndicatorType.SHA256,
            value="A" * 64,
        ),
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
    session.commit()

    return session, engine


def close_test_context(
    session: Session,
    engine: Engine,
) -> None:
    session.close()
    engine.dispose()


def test_correlates_matched_missing_and_unexpected_indicators() -> None:
    session, engine = create_test_context()

    message = ReceivedMessage(
        id="MSG-0001",
        request_id="REQ-0001",
        sender="security@resegoneretail.example",
        subject="Risposta alla richiesta REQ-0001",
        body_text=(
            "IOC confermato: 203.0.113.18. "
            "IOC aggiuntivo: 198.51.100.24."
        ),
        source_hash="b" * 64,
        received_at=datetime(
            2026,
            11,
            8,
            10,
            30,
            tzinfo=UTC,
        ),
        processing_status=MessageProcessingStatus.RECEIVED,
    )
    session.add(message)
    session.commit()

    result = correlate_message_indicators(
        session,
        "MSG-0001",
    )

    expected_ipv4 = Indicator(
        indicator_type=IndicatorType.IPV4,
        value="203.0.113.18",
    )
    unexpected_ipv4 = Indicator(
        indicator_type=IndicatorType.IPV4,
        value="198.51.100.24",
    )
    missing_sha256 = Indicator(
        indicator_type=IndicatorType.SHA256,
        value="a" * 64,
    )

    assert result.message_id == "MSG-0001"
    assert result.request_id == "REQ-0001"
    assert result.extracted_indicators == (
        expected_ipv4,
        unexpected_ipv4,
    )
    assert result.matched_indicators == (
        expected_ipv4,
    )
    assert result.unexpected_indicators == (
        unexpected_ipv4,
    )
    assert result.missing_indicators == (
        missing_sha256,
    )

    close_test_context(session, engine)


def test_finds_all_expected_indicators() -> None:
    session, engine = create_test_context()

    message = ReceivedMessage(
        id="MSG-0001",
        request_id="REQ-0001",
        sender="security@resegoneretail.example",
        subject="Risposta alla richiesta REQ-0001",
        body_text=(
            "IOC: 203.0.113.18. "
            f"SHA256: {'A' * 64}."
        ),
        source_hash="c" * 64,
        received_at=datetime(
            2026,
            11,
            8,
            10,
            30,
            tzinfo=UTC,
        ),
        processing_status=MessageProcessingStatus.RECEIVED,
    )
    session.add(message)
    session.commit()

    result = correlate_message_indicators(
        session,
        "MSG-0001",
    )

    assert len(result.extracted_indicators) == 2
    assert len(result.matched_indicators) == 2
    assert result.missing_indicators == ()
    assert result.unexpected_indicators == ()

    close_test_context(session, engine)


def test_counts_defanged_indicators_as_cited() -> None:
    session, engine = create_test_context()

    message = ReceivedMessage(
        id="MSG-0001",
        request_id="REQ-0001",
        sender="security@resegoneretail.example",
        subject="Risposta alla richiesta REQ-0001",
        body_text=(
            "- 203[.]0[.]113[.]18: confermiamo il blocco.\n"
            f"- {'A' * 64}: vi chiediamo un'eccezione.\n"
            "- 198(.)51(.)100(.)24: non lo conosciamo."
        ),
        source_hash="d" * 64,
        received_at=datetime(
            2026,
            11,
            8,
            10,
            30,
            tzinfo=UTC,
        ),
        processing_status=MessageProcessingStatus.RECEIVED,
    )
    session.add(message)
    session.commit()

    result = correlate_message_indicators(
        session,
        "MSG-0001",
    )

    expected_ipv4 = Indicator(
        indicator_type=IndicatorType.IPV4,
        value="203.0.113.18",
    )
    unexpected_ipv4 = Indicator(
        indicator_type=IndicatorType.IPV4,
        value="198.51.100.24",
    )

    assert expected_ipv4 in result.matched_indicators
    assert len(result.matched_indicators) == 2
    assert result.missing_indicators == ()
    assert result.unexpected_indicators == (
        unexpected_ipv4,
    )

    close_test_context(session, engine)


def test_rejects_message_without_request_reference() -> None:
    session, engine = create_test_context()

    message = ReceivedMessage(
        id="MSG-0001",
        request_id=None,
        sender="security@resegoneretail.example",
        subject="Risposta senza riferimento",
        body_text="IOC: 203.0.113.18.",
        source_hash="d" * 64,
        received_at=datetime(
            2026,
            11,
            8,
            10,
            30,
            tzinfo=UTC,
        ),
        processing_status=MessageProcessingStatus.RECEIVED,
    )
    session.add(message)
    session.commit()

    with pytest.raises(
        MessageCorrelationError,
        match=(
            "Received message is not associated "
            "with a validation request"
        ),
    ):
        correlate_message_indicators(
            session,
            "MSG-0001",
        )

    close_test_context(session, engine)


def test_rejects_unknown_message() -> None:
    session, engine = create_test_context()

    with pytest.raises(
        MessageCorrelationError,
        match="Received message does not exist",
    ):
        correlate_message_indicators(
            session,
            "MSG-NOT-FOUND",
        )

    close_test_context(session, engine)


@pytest.mark.parametrize(
    "invalid_message_id",
    [
        None,
        123,
        "",
        "   ",
        ["MSG-0001"],
        {"id": "MSG-0001"},
    ],
)
def test_rejects_invalid_message_id(
    invalid_message_id: object,
) -> None:
    session, engine = create_test_context()

    with pytest.raises(MessageCorrelationError):
        correlate_message_indicators(
            session,
            invalid_message_id,
        )

    close_test_context(session, engine)