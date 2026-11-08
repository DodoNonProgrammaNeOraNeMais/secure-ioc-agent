import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.database import create_sqlite_engine
from secure_ioc_agent.backend.models import (
    Base,
    Customer,
    CustomerStatus,
    ValidationRequest,
    ValidationRequestStatus,
)


def test_customer_can_have_multiple_validation_requests() -> None:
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
        status=ValidationRequestStatus.AWAITING_RESPONSE,
    )

    with Session(engine) as session:
        session.add(customer)
        session.add_all([first_request, second_request])
        session.commit()

        loaded_customer = session.scalar(
            select(Customer).where(Customer.id == "CUS-0001")
        )

        assert loaded_customer is not None
        assert loaded_customer.name == "Resegone Retail S.r.l."
        assert loaded_customer.status is CustomerStatus.ACTIVE
        assert {request.id for request in loaded_customer.validation_requests} == {
            "REQ-0001",
            "REQ-0002",
        }

    engine.dispose()


def test_validation_request_requires_existing_customer() -> None:
    engine = create_sqlite_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)

    invalid_request = ValidationRequest(
        id="REQ-9999",
        customer_id="CUS-NOT-EXISTING",
        status=ValidationRequestStatus.CREATED,
    )

    with Session(engine) as session:
        session.add(invalid_request)

        with pytest.raises(IntegrityError):
            session.commit()

        session.rollback()

    engine.dispose()


def test_validation_request_id_must_be_unique() -> None:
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
    duplicate_request = ValidationRequest(
        id="REQ-0001",
        customer=customer,
        status=ValidationRequestStatus.CREATED,
    )

    with Session(engine) as session:
        session.add_all([customer, first_request, duplicate_request])

        with pytest.raises(IntegrityError):
            session.commit()

        session.rollback()

    engine.dispose()


def test_validation_request_starts_at_version_one() -> None:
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

    with Session(engine) as session:
        session.add(validation_request)
        session.commit()
        session.refresh(validation_request)

        assert validation_request.version == 1
        assert validation_request.created_at is not None
        assert validation_request.sent_at is None

    engine.dispose()
@pytest.mark.parametrize(
    "invalid_name",
    [
        "",
        "   ",
    ],
)
def test_customer_name_cannot_be_blank(invalid_name: str) -> None:
    engine = create_sqlite_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)

    customer = Customer(
        id="CUS-0001",
        name=invalid_name,
        status=CustomerStatus.ACTIVE,
    )

    with Session(engine) as session:
        session.add(customer)

        with pytest.raises(IntegrityError):
            session.commit()

        session.rollback()

    engine.dispose()


def test_customer_with_requests_cannot_be_deleted() -> None:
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

    with Session(engine) as session:
        session.add(validation_request)
        session.commit()

        session.delete(customer)

        with pytest.raises(IntegrityError):
            session.commit()

        session.rollback()

        stored_request = session.get(ValidationRequest, "REQ-0001")
        assert stored_request is not None

    engine.dispose()
