from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.database import create_sqlite_engine
from secure_ioc_agent.backend.models import (
    Base,
    Customer,
    CustomerStatus,
    IndicatorRecord,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.security_list_repository import (
    get_customer_security_lists,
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
    IndicatorRecord,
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

    resegone_request = ValidationRequest(
        id="REQ-0001",
        customer=resegone_customer,
        status=ValidationRequestStatus.AWAITING_RESPONSE,
    )
    pizzo_badile_request = ValidationRequest(
        id="REQ-0002",
        customer=pizzo_badile_customer,
        status=ValidationRequestStatus.AWAITING_RESPONSE,
    )

    indicator_record = IndicatorRecord.from_indicator(
        record_id="IOC-0001",
        indicator=Indicator(
            indicator_type=IndicatorType.IPV4,
            value="203.0.113.18",
        ),
    )

    session = Session(engine)
    session.add_all(
        [
            resegone_request,
            pizzo_badile_request,
            indicator_record,
        ]
    )
    session.commit()

    return session, engine, current_time, indicator_record


def close_test_context(
    session: Session,
    engine: Engine,
) -> None:
    session.close()
    engine.dispose()


def test_reads_active_customer_security_lists() -> None:
    session, engine, current_time, indicator = create_test_context()

    blocklist_entry = BlocklistEntry(
        id="BLK-0001",
        customer_id="CUS-0001",
        indicator_id=indicator.id,
        active=True,
        source_request_id="REQ-0001",
        created_at=current_time,
    )
    exception_entry = ExceptionEntry(
        id="EXC-0001",
        customer_id="CUS-0001",
        indicator_id=indicator.id,
        reason="Servizio legittimo del cliente",
        valid_from=current_time - timedelta(days=1),
        valid_until=current_time + timedelta(days=30),
        active=True,
        source_request_id="REQ-0001",
    )
    session.add_all(
        [
            blocklist_entry,
            exception_entry,
        ]
    )
    session.commit()

    result = get_customer_security_lists(
        session=session,
        customer_id="CUS-0001",
        at_time=current_time,
    )

    assert result.customer_found is True
    assert len(result.blocklist_entries) == 1
    assert len(result.exception_entries) == 1
    assert (
        result.blocklist_entries[0].normalized_value
        == "203.0.113.18"
    )
    assert (
        result.exception_entries[0].reason
        == "Servizio legittimo del cliente"
    )

    close_test_context(session, engine)


def test_does_not_expose_other_customer_entries() -> None:
    session, engine, current_time, indicator = create_test_context()

    blocklist_entry = BlocklistEntry(
        id="BLK-0002",
        customer_id="CUS-0002",
        indicator_id=indicator.id,
        active=True,
        source_request_id="REQ-0002",
        created_at=current_time,
    )
    session.add(blocklist_entry)
    session.commit()

    result = get_customer_security_lists(
        session=session,
        customer_id="CUS-0001",
        at_time=current_time,
    )

    assert result.customer_found is True
    assert result.blocklist_entries == ()
    assert result.exception_entries == ()

    close_test_context(session, engine)


def test_excludes_inactive_and_expired_entries() -> None:
    session, engine, current_time, indicator = create_test_context()

    inactive_blocklist_entry = BlocklistEntry(
        id="BLK-0001",
        customer_id="CUS-0001",
        indicator_id=indicator.id,
        active=False,
        source_request_id="REQ-0001",
        created_at=current_time - timedelta(days=10),
        deactivated_at=current_time - timedelta(days=1),
    )
    expired_exception_entry = ExceptionEntry(
        id="EXC-0001",
        customer_id="CUS-0001",
        indicator_id=indicator.id,
        reason="Eccezione scaduta",
        valid_from=current_time - timedelta(days=30),
        valid_until=current_time - timedelta(seconds=1),
        active=True,
        source_request_id="REQ-0001",
    )
    session.add_all(
        [
            inactive_blocklist_entry,
            expired_exception_entry,
        ]
    )
    session.commit()

    result = get_customer_security_lists(
        session=session,
        customer_id="CUS-0001",
        at_time=current_time,
    )

    assert result.blocklist_entries == ()
    assert result.exception_entries == ()

    close_test_context(session, engine)


def test_prevents_duplicate_active_blocklist_entry() -> None:
    session, engine, current_time, indicator = create_test_context()

    session.add_all(
        [
            BlocklistEntry(
                id="BLK-0001",
                customer_id="CUS-0001",
                indicator_id=indicator.id,
                active=True,
                source_request_id="REQ-0001",
                created_at=current_time,
            ),
            BlocklistEntry(
                id="BLK-0002",
                customer_id="CUS-0001",
                indicator_id=indicator.id,
                active=True,
                source_request_id="REQ-0001",
                created_at=current_time,
            ),
        ]
    )

    with pytest.raises(IntegrityError):
        session.commit()

    session.rollback()
    close_test_context(session, engine)


def test_allows_inactive_history_and_one_active_entry() -> None:
    session, engine, current_time, indicator = create_test_context()

    session.add_all(
        [
            BlocklistEntry(
                id="BLK-0001",
                customer_id="CUS-0001",
                indicator_id=indicator.id,
                active=False,
                source_request_id="REQ-0001",
                created_at=current_time - timedelta(days=10),
                deactivated_at=current_time - timedelta(days=5),
            ),
            BlocklistEntry(
                id="BLK-0002",
                customer_id="CUS-0001",
                indicator_id=indicator.id,
                active=False,
                source_request_id="REQ-0001",
                created_at=current_time - timedelta(days=4),
                deactivated_at=current_time - timedelta(days=1),
            ),
            BlocklistEntry(
                id="BLK-0003",
                customer_id="CUS-0001",
                indicator_id=indicator.id,
                active=True,
                source_request_id="REQ-0001",
                created_at=current_time,
            ),
        ]
    )
    session.commit()

    result = get_customer_security_lists(
        session=session,
        customer_id="CUS-0001",
        at_time=current_time,
    )

    assert len(result.blocklist_entries) == 1
    assert result.blocklist_entries[0].entry_id == "BLK-0003"

    close_test_context(session, engine)


def test_rejects_invalid_exception_interval() -> None:
    session, engine, current_time, indicator = create_test_context()

    session.add(
        ExceptionEntry(
            id="EXC-0001",
            customer_id="CUS-0001",
            indicator_id=indicator.id,
            reason="Intervallo non valido",
            valid_from=current_time,
            valid_until=current_time,
            active=True,
            source_request_id="REQ-0001",
        )
    )

    with pytest.raises(IntegrityError):
        session.commit()

    session.rollback()
    close_test_context(session, engine)


def test_returns_not_found_for_unknown_customer() -> None:
    session, engine, current_time, _ = create_test_context()

    result = get_customer_security_lists(
        session=session,
        customer_id="CUS-NOT-FOUND",
        at_time=current_time,
    )

    assert result.customer_found is False
    assert result.blocklist_entries == ()
    assert result.exception_entries == ()

    close_test_context(session, engine)