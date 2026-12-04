import re
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.message_eligibility import (
    require_message_eligible_for_plan,
)
from secure_ioc_agent.backend.models import (
    Customer,
    CustomerContact,
    CustomerStatus,
    IndicatorRecord,
    ReceivedMessage,
    RequestIndicator,
    ValidationRequest,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.checks import as_utc, validate_database_path
from secure_ioc_agent.cli.seed_demo import (
    CONTACT_EMAIL,
    CONTACT_ID,
    CONTACT_VALID_FROM,
    CUSTOMER_ID,
    CUSTOMER_NAME,
    IPV4_INDICATOR_ID,
    IPV4_VALUE,
    MESSAGE_BODY,
    MESSAGE_ID,
    MESSAGE_SENDER,
    REQUEST_ID,
    SHA256_INDICATOR_ID,
    SHA256_VALUE,
    DemoSeedError,
    DemoSeedStatus,
    seed_demo_database,
)
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType
from secure_ioc_agent.ingestion.indicator_extractor import extract_indicators


def create_test_context(
    tmp_path: Path,
) -> tuple[sessionmaker[Session], Engine]:
    database_path = tmp_path / "demo-test.db"
    database_url = f"sqlite+pysqlite:///{database_path.as_posix()}"
    engine = create_sqlite_engine(database_url)
    create_database_schema(engine)
    return create_session_factory(engine), engine


def test_creates_complete_demo_data(tmp_path: Path) -> None:
    session_factory, engine = create_test_context(tmp_path)
    result = seed_demo_database(session_factory)
    assert result.status is DemoSeedStatus.CREATED
    assert result.contact_id == CONTACT_ID

    with session_factory() as session:
        customer = session.get(Customer, CUSTOMER_ID)
        contact = session.get(CustomerContact, CONTACT_ID)
        request = session.get(ValidationRequest, REQUEST_ID)
        message = session.get(ReceivedMessage, MESSAGE_ID)
        ipv4_record = session.get(IndicatorRecord, IPV4_INDICATOR_ID)
        sha256_record = session.get(IndicatorRecord, SHA256_INDICATOR_ID)

        assert customer is not None
        assert contact is not None
        assert request is not None
        assert message is not None
        assert ipv4_record is not None
        assert sha256_record is not None
        assert customer.name == CUSTOMER_NAME
        assert customer.status is CustomerStatus.ACTIVE
        assert contact.customer_id == CUSTOMER_ID
        assert contact.display_email == CONTACT_EMAIL
        assert contact.normalized_email == CONTACT_EMAIL
        assert contact.is_authorized is True
        assert as_utc(contact.valid_from) == CONTACT_VALID_FROM
        assert contact.valid_until is None
        assert request.customer_id == CUSTOMER_ID
        assert message.request_id == REQUEST_ID
        assert message.sender == MESSAGE_SENDER
        assert ipv4_record.normalized_value == IPV4_VALUE
        assert sha256_record.normalized_value == SHA256_VALUE
        assert session.scalar(select(func.count()).select_from(RequestIndicator)) == 2

    engine.dispose()


def test_seed_is_idempotent(tmp_path: Path) -> None:
    session_factory, engine = create_test_context(tmp_path)
    assert seed_demo_database(session_factory).status is DemoSeedStatus.CREATED
    assert seed_demo_database(session_factory).status is DemoSeedStatus.ALREADY_PRESENT
    with session_factory() as session:
        assert session.scalar(select(func.count()).select_from(Customer)) == 1
        assert session.scalar(select(func.count()).select_from(CustomerContact)) == 1
        assert session.scalar(select(func.count()).select_from(ValidationRequest)) == 1
        assert session.scalar(select(func.count()).select_from(ReceivedMessage)) == 1
        assert session.scalar(select(func.count()).select_from(IndicatorRecord)) == 2
        assert session.scalar(select(func.count()).select_from(RequestIndicator)) == 2
    engine.dispose()


def test_upgrades_legacy_demo_without_contact(tmp_path: Path) -> None:
    session_factory, engine = create_test_context(tmp_path)
    assert seed_demo_database(session_factory).status is DemoSeedStatus.CREATED
    with session_factory() as session:
        contact = session.get(CustomerContact, CONTACT_ID)
        assert contact is not None
        session.delete(contact)
        session.commit()
    assert seed_demo_database(session_factory).status is DemoSeedStatus.UPGRADED
    with session_factory() as session:
        contact = session.get(CustomerContact, CONTACT_ID)
        assert contact is not None
        assert contact.customer_id == CUSTOMER_ID
        assert contact.normalized_email == CONTACT_EMAIL
        assert contact.is_authorized is True
        assert as_utc(contact.valid_from) == CONTACT_VALID_FROM
        assert contact.valid_until is None
    engine.dispose()


def test_rejects_partial_existing_demo_data(tmp_path: Path) -> None:
    session_factory, engine = create_test_context(tmp_path)
    with session_factory() as session:
        session.add(Customer(id=CUSTOMER_ID, name=CUSTOMER_NAME, status=CustomerStatus.ACTIVE))
        session.commit()
    with pytest.raises(DemoSeedError, match="partial existing data set"):
        seed_demo_database(session_factory)
    engine.dispose()


def test_rejects_modified_existing_contact(tmp_path: Path) -> None:
    session_factory, engine = create_test_context(tmp_path)
    seed_demo_database(session_factory)
    with session_factory() as session:
        contact = session.get(CustomerContact, CONTACT_ID)
        assert contact is not None
        contact.is_authorized = False
        session.commit()
    with pytest.raises(DemoSeedError, match="contact differs"):
        seed_demo_database(session_factory)
    engine.dispose()


def test_contact_interval_supports_scenarios_04_and_05(tmp_path: Path) -> None:
    session_factory, engine = create_test_context(tmp_path)
    seed_demo_database(session_factory)
    with session_factory() as session:
        contact = session.get(CustomerContact, CONTACT_ID)
        assert contact is not None
        before_validity = datetime(2026, 10, 31, 15, 30, tzinfo=UTC)
        during_validity = datetime(2026, 11, 8, 15, 30, tzinfo=UTC)
        contact_valid_from = as_utc(contact.valid_from)
        assert before_validity < contact_valid_from
        assert during_validity >= contact_valid_from
        assert contact.valid_until is None
    engine.dispose()


def test_demo_sha256_is_a_realistic_fixed_value() -> None:
    assert re.fullmatch(r"[0-9a-f]{64}", SHA256_VALUE) is not None
    assert len(set(SHA256_VALUE)) > 8
    assert SHA256_VALUE == sha256(
        b"secure-ioc-agent demo sample: REQ-0001 IOC-0002"
    ).hexdigest()


def test_demo_message_reads_as_a_customer_reply(tmp_path: Path) -> None:
    session_factory, engine = create_test_context(tmp_path)
    seed_demo_database(session_factory)
    with session_factory() as session:
        message = session.get(ReceivedMessage, MESSAGE_ID)
        assert message is not None
        assert message.body_text == MESSAGE_BODY
    assert MESSAGE_BODY.startswith("Buongiorno,")
    assert REQUEST_ID in MESSAGE_BODY
    assert MESSAGE_BODY.endswith("Ufficio IT\nResegone Retail S.r.l.")
    assert "—" not in MESSAGE_BODY
    engine.dispose()


def test_demo_message_is_eligible_for_both_indicators(tmp_path: Path) -> None:
    session_factory, engine = create_test_context(tmp_path)
    seed_demo_database(session_factory)
    with session_factory() as session:
        require_message_eligible_for_plan(
            session=session,
            message_id=MESSAGE_ID,
            request_id=REQUEST_ID,
            indicators=[
                Indicator(indicator_type=IndicatorType.IPV4, value=IPV4_VALUE),
                Indicator(indicator_type=IndicatorType.SHA256, value=SHA256_VALUE),
            ],
        )
        assert set(extract_indicators(MESSAGE_BODY)) == {
            Indicator(indicator_type=IndicatorType.IPV4, value=IPV4_VALUE),
            Indicator(indicator_type=IndicatorType.SHA256, value=SHA256_VALUE),
        }
    engine.dispose()


def test_database_with_old_demo_values_asks_for_a_new_file(tmp_path: Path) -> None:
    session_factory, engine = create_test_context(tmp_path)
    seed_demo_database(session_factory)
    with session_factory() as session:
        sha256_record = session.get(IndicatorRecord, SHA256_INDICATOR_ID)
        assert sha256_record is not None
        sha256_record.normalized_value = "a" * 64
        session.commit()
    with pytest.raises(DemoSeedError, match="create a new database file"):
        seed_demo_database(session_factory)
    engine.dispose()


def test_database_with_old_message_text_asks_for_a_new_file(tmp_path: Path) -> None:
    session_factory, engine = create_test_context(tmp_path)
    seed_demo_database(session_factory)
    with session_factory() as session:
        message = session.get(ReceivedMessage, MESSAGE_ID)
        assert message is not None
        message.body_text = "Confermiamo il blocco dell'indirizzo IPv4 203.0.113.18."
        session.commit()
    with pytest.raises(DemoSeedError, match="create a new database file"):
        seed_demo_database(session_factory)
    engine.dispose()


@pytest.mark.parametrize("name", ["demo.txt", "demo.json", "demo.exe", "demo"])
def test_rejects_invalid_database_extension(tmp_path: Path, name: str) -> None:
    with pytest.raises(ValueError, match="Database path"):
        validate_database_path(str(tmp_path / name))


@pytest.mark.parametrize("name", ["demo.db", "demo.sqlite", "demo.sqlite3"])
def test_accepts_supported_database_extension(tmp_path: Path, name: str) -> None:
    path = validate_database_path(str(tmp_path / name))
    assert path.name == name
    assert path.parent.exists()
