from sqlalchemy import text
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.database import create_sqlite_engine


def test_sqlite_connection_and_foreign_keys() -> None:
    engine = create_sqlite_engine("sqlite+pysqlite:///:memory:")

    with Session(engine) as session:
        sqlite_version = session.execute(
            text("SELECT sqlite_version()")
        ).scalar_one()

        foreign_keys_enabled = session.execute(
            text("PRAGMA foreign_keys")
        ).scalar_one()

    assert isinstance(sqlite_version, str)
    assert sqlite_version
    assert foreign_keys_enabled == 1

    engine.dispose()