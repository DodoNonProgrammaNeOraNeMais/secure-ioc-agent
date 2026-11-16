"""Database configuration for the local SQLite backend."""

import sqlite3
from pathlib import Path

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import ConnectionPoolEntry, NullPool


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


_DATABASE_SUFFIXES = frozenset({".db", ".sqlite", ".sqlite3"})


def create_readonly_sqlite_engine(database_path: str) -> Engine:
    """Create an engine that can only read an existing SQLite file.

    The file is opened with the SQLite URI option mode=ro: every write
    is refused by SQLite itself, whatever the calling code does. The
    file is never created and the schema is never touched.
    """
    if not isinstance(database_path, str) or not database_path.strip():
        raise ValueError("Database path cannot be blank")

    path = Path(database_path.strip()).expanduser().resolve()

    if path.suffix.lower() not in _DATABASE_SUFFIXES:
        raise ValueError(
            "Database file must use .db, .sqlite, or .sqlite3"
        )

    if not path.is_file():
        raise ValueError("Database file does not exist")

    read_only_uri = f"{path.as_uri()}?mode=ro"

    def connect() -> sqlite3.Connection:
        connection = sqlite3.connect(
            read_only_uri,
            uri=True,
            check_same_thread=False,
        )
        # Second barrier inside the connection: no statement may write.
        connection.execute("PRAGMA query_only=ON")
        return connection

    return create_engine(
        "sqlite+pysqlite://",
        creator=connect,
        poolclass=NullPool,
    )


def create_session_factory(
    engine: Engine,
) -> sessionmaker[Session]:
    """Create sessions that do not expire loaded data after commit."""
    return sessionmaker(
        bind=engine,
        class_=Session,
        expire_on_commit=False,
    )