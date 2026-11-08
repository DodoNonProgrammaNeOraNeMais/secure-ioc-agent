import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.database import create_sqlite_engine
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
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType


def test_request_can_contain_multiple_indicators() -> None:
    engine = create_sqlite_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)

    customer = Customer(
        id="CUS-0001",
        name="Resegone Retail S.r.l.",
        status=CustomerStatus.ACTIVE,
    )
    validation_request = ValidationRequest(
        id="REQ-0001",
        customer=customer,
        status=ValidationRequestStatus.CREATED,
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

    with Session(engine) as session:
        session.add(validation_request)
        session.commit()

        loaded_request = session.scalar(
            select(ValidationRequest).where(
                ValidationRequest.id == "REQ-0001"
            )
        )

        assert loaded_request is not None
        assert {
            (
                link.indicator.indicator_type,
                link.indicator.normalized_value,
                link.proposed_action,
            )
            for link in loaded_request.indicator_links
        } == {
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
        }

    engine.dispose()


def test_same_indicator_can_belong_to_multiple_requests() -> None:
    engine = create_sqlite_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)

    customer = Customer(
        id="CUS-0001",
        name="Resegone Retail S.r.l.",
        status=CustomerStatus.ACTIVE,
    )
    first_request = ValidationRequest(
        id="REQ-0001",
        customer=customer,
        status=ValidationRequestStatus.CREATED,
    )
    second_request = ValidationRequest(
        id="REQ-0002",
        customer=customer,
        status=ValidationRequestStatus.CREATED,
    )
    indicator_record = IndicatorRecord.from_indicator(
        record_id="IOC-0001",
        indicator=Indicator(
            indicator_type=IndicatorType.IPV4,
            value="203.0.113.18",
        ),
    )

    first_request.indicator_links.append(
        RequestIndicator(
            indicator=indicator_record,
            proposed_action=ProposedAction.BLOCK,
        )
    )
    second_request.indicator_links.append(
        RequestIndicator(
            indicator=indicator_record,
            proposed_action=ProposedAction.REVIEW,
        )
    )

    with Session(engine) as session:
        session.add_all([first_request, second_request])
        session.commit()

        stored_indicators = session.scalars(
            select(IndicatorRecord)
        ).all()

        assert len(stored_indicators) == 1
        assert len(indicator_record.request_links) == 2

    engine.dispose()


def test_duplicate_normalized_indicator_is_rejected() -> None:
    engine = create_sqlite_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)

    first_record = IndicatorRecord.from_indicator(
        record_id="IOC-0001",
        indicator=Indicator(
            indicator_type=IndicatorType.SHA256,
            value="A" * 64,
        ),
    )
    duplicate_record = IndicatorRecord.from_indicator(
        record_id="IOC-0002",
        indicator=Indicator(
            indicator_type=IndicatorType.SHA256,
            value="a" * 64,
        ),
    )

    with Session(engine) as session:
        session.add_all([first_record, duplicate_record])

        with pytest.raises(IntegrityError):
            session.commit()

        session.rollback()

    engine.dispose()


def test_same_indicator_cannot_be_added_twice_to_request() -> None:
    engine = create_sqlite_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)

    customer = Customer(
        id="CUS-0001",
        name="Resegone Retail S.r.l.",
        status=CustomerStatus.ACTIVE,
    )
    validation_request = ValidationRequest(
        id="REQ-0001",
        customer=customer,
        status=ValidationRequestStatus.CREATED,
    )
    indicator_record = IndicatorRecord.from_indicator(
        record_id="IOC-0001",
        indicator=Indicator(
            indicator_type=IndicatorType.IPV4,
            value="203.0.113.18",
        ),
    )

    validation_request.indicator_links.extend(
        [
            RequestIndicator(
                indicator=indicator_record,
                proposed_action=ProposedAction.BLOCK,
            ),
            RequestIndicator(
                indicator=indicator_record,
                proposed_action=ProposedAction.BLOCK,
            ),
        ]
    )

    with Session(engine) as session:
        session.add(validation_request)

        with pytest.raises(IntegrityError):
            session.commit()

        session.rollback()

    engine.dispose()