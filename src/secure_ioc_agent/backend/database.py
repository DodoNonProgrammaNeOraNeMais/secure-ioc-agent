"""Database configuration for the local SQLite backend."""

import sqlite3

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import ConnectionPoolEntry


def create_sqlite_engine(database_url: str) -> Engine:
    """Create a SQLite engine with foreign-key enforcement enabled."""
    if not database_url.startswith("sqlite+pysqlite://"):
        raise ValueError("Only sqlite+pysqlite database URLs are supported")

    engine = create_engine(database_url)

    @event.listens_for(engine, "connect")
    def enable_sqlite_foreign_keys(
        dbapi_connection: sqlite3.Connection,
        connection_record: ConnectionPoolEntry,
    ) -> None:
        del connection_record

        cursor = dbapi_connection.cursor()

        try:
            cursor.execute("PRAGMA foreign_keys=ON")
        finally:
            cursor.close()

    return engine


def create_session_factory(
    engine: Engine,
) -> sessionmaker[Session]:
    """Create sessions that do not expire loaded data after commit."""
    return sessionmaker(
        bind=engine,
        class_=Session,
        expire_on_commit=False,
    )