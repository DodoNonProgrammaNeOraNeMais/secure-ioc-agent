from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.database import create_sqlite_engine
from secure_ioc_agent.backend.models import (
    Base,
    Customer,
    CustomerContact,
    CustomerStatus,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.sender_validation import (
    validate_message_sender,
)


def create_seeded_session() -> tuple[Session, Engine, datetime]:
    engine = create_sqlite_engine(
        "sqlite+pysqlite:///:memory:"
    )
    Base.metadata.create_all(engine)

    message_time = datetime(
        2026,
        11,
        8,
        9,
        0,
        tzinfo=UTC,
    )

    resegone_customer = Customer(
        id="CUS-0001",
        name="Resegone Retail S.r.l.",
        status=CustomerStatus.ACTIVE,
    )
    pizzo_badile_customer = Customer(
        id="CUS-0002",
        name="PizzoBadileCamuno S.r.l.",
        status=CustomerStatus.ACTIVE,
    )

    validation_request = ValidationRequest(
        id="REQ-0001",
        customer=resegone_customer,
        status=ValidationRequestStatus.AWAITING_RESPONSE,
    )

    resegone_contact = CustomerContact(
        id="CON-0001",
        customer=resegone_customer,
        display_email="security@ResegoneRetail.example",
        normalized_email=(
            "security@resegoneretail.example"
        ),
        is_authorized=True,
        valid_from=message_time - timedelta(days=30),
        valid_until=None,
    )
    pizzo_badile_contact = CustomerContact(
        id="CON-0002",
        customer=pizzo_badile_customer,
        display_email=(
            "security@PizzoBadileCamuno.example"
        ),
        normalized_email=(
            "security@pizzobadilecamuno.example"
        ),
        is_authorized=True,
        valid_from=message_time - timedelta(days=30),
        valid_until=None,
    )

    session = Session(engine)
    session.add_all(
        [
            validation_request,
            pizzo_badile_customer,
            resegone_contact,
            pizzo_badile_contact,
        ]
    )
    session.commit()

    return session, engine, message_time


def close_test_database(
    session: Session,
    engine: Engine,
) -> None:
    session.close()
    engine.dispose()


def test_accepts_authorized_sender_for_request_customer() -> None:
    session, engine, message_time = create_seeded_session()

    result = validate_message_sender(
        session=session,
        request_id="REQ-0001",
        sender="security@ResegoneRetail.example",
        received_at=message_time,
    )

    assert result.request_found is True
    assert result.normalized_sender == (
        "security@resegoneretail.example"
    )
    assert result.customer_match is True
    assert result.authorized_contact is True
    assert result.valid_at_message_time is True
    assert result.authentication_verified is False
    assert result.contact_id == "CON-0001"

    close_test_database(session, engine)


def test_rejects_sender_authorized_for_other_customer() -> None:
    session, engine, message_time = create_seeded_session()

    result = validate_message_sender(
        session=session,
        request_id="REQ-0001",
        sender=(
            "security@PizzoBadileCamuno.example"
        ),
        received_at=message_time,
    )

    assert result.request_found is True
    assert result.normalized_sender == (
        "security@pizzobadilecamuno.example"
    )
    assert result.customer_match is False
    assert result.authorized_contact is True
    assert result.valid_at_message_time is False
    assert result.authentication_verified is False
    assert result.contact_id == "CON-0002"

    close_test_database(session, engine)


def test_rejects_unknown_sender() -> None:
    session, engine, message_time = create_seeded_session()

    result = validate_message_sender(
        session=session,
        request_id="REQ-0001",
        sender="unknown@resegoneretail.example",
        received_at=message_time,
    )

    assert result.request_found is True
    assert result.normalized_sender == (
        "unknown@resegoneretail.example"
    )
    assert result.customer_match is False
    assert result.authorized_contact is False
    assert result.valid_at_message_time is False
    assert result.authentication_verified is False
    assert result.contact_id is None

    close_test_database(session, engine)


def test_rejects_disabled_contact() -> None:
    session, engine, message_time = create_seeded_session()

    contact = session.get(CustomerContact, "CON-0001")
    assert contact is not None

    contact.is_authorized = False
    session.commit()

    result = validate_message_sender(
        session=session,
        request_id="REQ-0001",
        sender="security@ResegoneRetail.example",
        received_at=message_time,
    )

    assert result.customer_match is True
    assert result.authorized_contact is False
    assert result.valid_at_message_time is False
    assert result.authentication_verified is False

    close_test_database(session, engine)


def test_rejects_contact_before_validity_period() -> None:
    session, engine, message_time = create_seeded_session()

    contact = session.get(CustomerContact, "CON-0001")
    assert contact is not None

    contact.valid_from = message_time + timedelta(days=1)
    session.commit()

    result = validate_message_sender(
        session=session,
        request_id="REQ-0001",
        sender="security@ResegoneRetail.example",
        received_at=message_time,
    )

    assert result.customer_match is True
    assert result.authorized_contact is True
    assert result.valid_at_message_time is False

    close_test_database(session, engine)


def test_rejects_expired_contact() -> None:
    session, engine, message_time = create_seeded_session()

    contact = session.get(CustomerContact, "CON-0001")
    assert contact is not None

    contact.valid_until = message_time - timedelta(seconds=1)
    session.commit()

    result = validate_message_sender(
        session=session,
        request_id="REQ-0001",
        sender="security@ResegoneRetail.example",
        received_at=message_time,
    )

    assert result.customer_match is True
    assert result.authorized_contact is True
    assert result.valid_at_message_time is False

    close_test_database(session, engine)


def test_accepts_contact_until_exclusive_end_time() -> None:
    session, engine, message_time = create_seeded_session()

    contact = session.get(CustomerContact, "CON-0001")
    assert contact is not None

    contact.valid_until = message_time
    session.commit()

    result = validate_message_sender(
        session=session,
        request_id="REQ-0001",
        sender="security@ResegoneRetail.example",
        received_at=message_time,
    )

    assert result.customer_match is True
    assert result.authorized_contact is True
    assert result.valid_at_message_time is False

    close_test_database(session, engine)


def test_returns_not_found_for_unknown_request() -> None:
    session, engine, message_time = create_seeded_session()

    result = validate_message_sender(
        session=session,
        request_id="REQ-NOT-FOUND",
        sender="security@ResegoneRetail.example",
        received_at=message_time,
    )

    assert result.request_found is False
    assert result.normalized_sender is None
    assert result.customer_match is False
    assert result.authorized_contact is False
    assert result.valid_at_message_time is False
    assert result.authentication_verified is False
    assert result.contact_id is None

    close_test_database(session, engine)


@pytest.mark.parametrize(
    "invalid_sender",
    [
        None,
        123,
        "",
        "security",
        "security@",
        "@resegoneretail.example",
        "security@@resegoneretail.example",
        "security@invalid_domain",
        ".security@resegoneretail.example",
        "security.@resegoneretail.example",
        "se..curity@resegoneretail.example",
        "security@-resegone.example",
        "security@resegone-.example",
    ],
)
def test_rejects_malformed_sender(
    invalid_sender: object,
) -> None:
    session, engine, message_time = create_seeded_session()

    result = validate_message_sender(
        session=session,
        request_id="REQ-0001",
        sender=invalid_sender,
        received_at=message_time,
    )

    assert result.request_found is True
    assert result.normalized_sender is None
    assert result.customer_match is False
    assert result.authorized_contact is False
    assert result.valid_at_message_time is False
    assert result.authentication_verified is False
    assert result.contact_id is None

    close_test_database(session, engine)


def test_rejects_duplicate_contact_for_same_customer() -> None:
    session, engine, message_time = create_seeded_session()

    duplicate_contact = CustomerContact(
        id="CON-0099",
        customer_id="CUS-0001",
        display_email="security@resegoneretail.example",
        normalized_email=(
            "security@resegoneretail.example"
        ),
        is_authorized=True,
        valid_from=message_time,
    )
    session.add(duplicate_contact)

    with pytest.raises(IntegrityError):
        session.commit()

    session.rollback()
    close_test_database(session, engine)


def test_rejects_invalid_contact_validity_interval() -> None:
    session, engine, message_time = create_seeded_session()

    invalid_contact = CustomerContact(
        id="CON-0098",
        customer_id="CUS-0001",
        display_email="other@ResegoneRetail.example",
        normalized_email="other@resegoneretail.example",
        is_authorized=True,
        valid_from=message_time,
        valid_until=message_time,
    )
    session.add(invalid_contact)

    with pytest.raises(IntegrityError):
        session.commit()

    session.rollback()
    close_test_database(session, engine)