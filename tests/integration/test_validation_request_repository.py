from pathlib import Path

from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.models import (
    Base,
    Customer,
    CustomerStatus,
    IndicatorRecord,
    ProposedAction,
    RequestIndicator,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.repositories import get_validation_request
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType


def test_retrieves_complete_request_from_new_session(
    tmp_path: Path,
) -> None:
    database_path = tmp_path / "test.db"
    database_url = f"sqlite+pysqlite:///{database_path.as_posix()}"

    engine = create_sqlite_engine(database_url)
    Base.metadata.create_all(engine)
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

    with session_factory() as session:
        session.add(validation_request)
        session.commit()

    with session_factory() as session:
        details = get_validation_request(session, "REQ-0001")

    assert details is not None
    assert details.request_id == "REQ-0001"
    assert details.customer_id == "CUS-0001"
    assert details.customer_name == "Resegone Retail S.r.l."
    assert details.status is ValidationRequestStatus.AWAITING_RESPONSE
    assert details.version == 1

    assert tuple(
        (
            item.indicator_type,
            item.normalized_value,
            item.proposed_action,
        )
        for item in details.indicators
    ) == (
        (
            IndicatorType.IPV4,
            "203.0.113.18",
            ProposedAction.BLOCK,
        ),
        (
            IndicatorType.SHA256,
            "a" * 64,
            ProposedAction.REVIEW,
        ),
    )

    engine.dispose()


def test_returns_none_for_unknown_request(tmp_path: Path) -> None:
    database_path = tmp_path / "test.db"
    database_url = f"sqlite+pysqlite:///{database_path.as_posix()}"

    engine = create_sqlite_engine(database_url)
    Base.metadata.create_all(engine)
    session_factory = create_session_factory(engine)

    with session_factory() as session:
        details = get_validation_request(
            session,
            "REQ-NOT-FOUND",
        )

    assert details is None

    engine.dispose()