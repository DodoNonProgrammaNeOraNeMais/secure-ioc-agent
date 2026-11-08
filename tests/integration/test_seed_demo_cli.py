from pathlib import Path

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.models import (
    Customer,
    CustomerStatus,
    IndicatorRecord,
    ReceivedMessage,
    RequestIndicator,
    ValidationRequest,
)
from secure_ioc_agent.backend.schema import (
    create_database_schema,
)
from secure_ioc_agent.cli.seed_demo import (
    CUSTOMER_ID,
    CUSTOMER_NAME,
    IPV4_INDICATOR_ID,
    IPV4_VALUE,
    MESSAGE_ID,
    MESSAGE_SENDER,
    REQUEST_ID,
    SHA256_INDICATOR_ID,
    SHA256_VALUE,
    DemoSeedError,
    DemoSeedStatus,
    _validate_database_path,
    seed_demo_database,
)


def create_test_context(
    tmp_path: Path,
) -> tuple[
    sessionmaker[Session],
    Engine,
]:
    """Create one empty temporary demo database."""
    database_path = tmp_path / "demo-test.db"
    database_url = (
        "sqlite+pysqlite:///"
        f"{database_path.as_posix()}"
    )

    engine = create_sqlite_engine(
        database_url
    )
    create_database_schema(engine)
    session_factory = create_session_factory(
        engine
    )

    return session_factory, engine


def test_creates_complete_demo_data(
    tmp_path: Path,
) -> None:
    session_factory, engine = (
        create_test_context(tmp_path)
    )

    result = seed_demo_database(
        session_factory
    )

    assert result.status is DemoSeedStatus.CREATED
    assert result.customer_id == CUSTOMER_ID
    assert result.request_id == REQUEST_ID
    assert result.message_id == MESSAGE_ID
    assert result.indicator_ids == (
        IPV4_INDICATOR_ID,
        SHA256_INDICATOR_ID,
    )

    with session_factory() as session:
        customer = session.get(
            Customer,
            CUSTOMER_ID,
        )
        request = session.get(
            ValidationRequest,
            REQUEST_ID,
        )
        message = session.get(
            ReceivedMessage,
            MESSAGE_ID,
        )
        ipv4_record = session.get(
            IndicatorRecord,
            IPV4_INDICATOR_ID,
        )
        sha256_record = session.get(
            IndicatorRecord,
            SHA256_INDICATOR_ID,
        )

        assert customer is not None
        assert request is not None
        assert message is not None
        assert ipv4_record is not None
        assert sha256_record is not None

        assert customer.name == CUSTOMER_NAME
        assert customer.status is CustomerStatus.ACTIVE
        assert request.customer_id == CUSTOMER_ID
        assert message.request_id == REQUEST_ID
        assert message.sender == MESSAGE_SENDER

        assert ipv4_record.normalized_value == (
            IPV4_VALUE
        )
        assert sha256_record.normalized_value == (
            SHA256_VALUE
        )

        link_count = session.scalar(
            select(func.count()).select_from(
                RequestIndicator
            )
        )

        assert link_count == 2

    engine.dispose()


def test_seed_is_idempotent(
    tmp_path: Path,
) -> None:
    session_factory, engine = (
        create_test_context(tmp_path)
    )

    first_result = seed_demo_database(
        session_factory
    )
    second_result = seed_demo_database(
        session_factory
    )

    assert first_result.status is DemoSeedStatus.CREATED
    assert second_result.status is (
        DemoSeedStatus.ALREADY_PRESENT
    )

    with session_factory() as session:
        customer_count = session.scalar(
            select(func.count()).select_from(
                Customer
            )
        )
        request_count = session.scalar(
            select(func.count()).select_from(
                ValidationRequest
            )
        )
        message_count = session.scalar(
            select(func.count()).select_from(
                ReceivedMessage
            )
        )
        indicator_count = session.scalar(
            select(func.count()).select_from(
                IndicatorRecord
            )
        )
        link_count = session.scalar(
            select(func.count()).select_from(
                RequestIndicator
            )
        )

        assert customer_count == 1
        assert request_count == 1
        assert message_count == 1
        assert indicator_count == 2
        assert link_count == 2

    engine.dispose()


def test_rejects_partial_existing_demo_data(
    tmp_path: Path,
) -> None:
    session_factory, engine = (
        create_test_context(tmp_path)
    )

    with session_factory() as session:
        session.add(
            Customer(
                id=CUSTOMER_ID,
                name=CUSTOMER_NAME,
                status=CustomerStatus.ACTIVE,
            )
        )
        session.commit()

    with pytest.raises(
        DemoSeedError,
        match="partial existing data set",
    ):
        seed_demo_database(
            session_factory
        )

    with session_factory() as session:
        assert session.get(
            Customer,
            CUSTOMER_ID,
        ) is not None
        assert session.get(
            ValidationRequest,
            REQUEST_ID,
        ) is None
        assert session.get(
            ReceivedMessage,
            MESSAGE_ID,
        ) is None
        assert session.get(
            IndicatorRecord,
            IPV4_INDICATOR_ID,
        ) is None
        assert session.get(
            IndicatorRecord,
            SHA256_INDICATOR_ID,
        ) is None

    engine.dispose()


@pytest.mark.parametrize(
    "name",
    [
        "demo.txt",
        "demo.json",
        "demo.exe",
        "demo",
    ],
)
def test_rejects_invalid_database_extension(
    tmp_path: Path,
    name: str,
) -> None:
    with pytest.raises(
        ValueError,
        match="Database path",
    ):
        _validate_database_path(
            str(tmp_path / name)
        )


@pytest.mark.parametrize(
    "name",
    [
        "demo.db",
        "demo.sqlite",
        "demo.sqlite3",
    ],
)
def test_accepts_supported_database_extension(
    tmp_path: Path,
    name: str,
) -> None:
    path = _validate_database_path(
        str(tmp_path / name)
    )

    assert path.name == name
    assert path.parent.exists()