"""Database configuration for the local SQLite backend."""

import sqlite3
from pathlib import Path

from sqlalchemy import Connection, Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import ConnectionPoolEntry, NullPool

from secure_ioc_agent.checks import SQLITE_SUFFIXES

# Seconds a connection waits for another writer's lock before SQLite
# reports "database is locked". Long enough for any single application,
# plan or approval transaction, short enough to report a stuck writer.
SQLITE_LOCK_TIMEOUT_SECONDS = 10.0

# Connection execution option read by the "begin" listener below.
_BEGIN_IMMEDIATE_OPTION = "secure_ioc_begin_immediate"
# Key in the DBAPI connection info: whether the current transaction was
# opened with BEGIN IMMEDIATE by the listener.
_IMMEDIATE_ACTIVE_KEY = "secure_ioc_immediate_active"


def build_database_url(database_path: object) -> str:
    """Return a SQLite URL for an existing or new local database file."""
    if not isinstance(database_path, str):
        raise TypeError("Database path must be a string")

    normalized_path = database_path.strip()

    if not normalized_path:
        raise ValueError("Database path cannot be blank")

    path = Path(normalized_path).expanduser().resolve()

    if path.suffix.lower() not in SQLITE_SUFFIXES:
        raise ValueError(
            "Database file must use .db, .sqlite, or .sqlite3"
        )

    return f"sqlite+pysqlite:///{path.as_posix()}"


def create_sqlite_engine(
    database_url: str,
    lock_timeout_seconds: float = SQLITE_LOCK_TIMEOUT_SECONDS,
) -> Engine:
    """Create a SQLite engine with foreign-key enforcement enabled.

    Transactions keep the default pysqlite behaviour (the transaction
    starts at the first write) unless they are opened with
    begin_immediate_transaction: then SQLite takes the write lock at once,
    before the first read of the transaction.
    """
    if not database_url.startswith("sqlite+pysqlite://"):
        raise ValueError("Only sqlite+pysqlite database URLs are supported")

    if not 0 < lock_timeout_seconds <= 60:
        raise ValueError("Lock timeout must be between 0 and 60 seconds")

    engine = create_engine(
        database_url,
        connect_args={"timeout": lock_timeout_seconds},
    )

    @event.listens_for(engine, "begin")
    def begin_immediate_when_requested(connection: Connection) -> None:
        immediate = bool(
            connection.get_execution_options().get(_BEGIN_IMMEDIATE_OPTION)
        )

        if immediate:
            # pysqlite sees an open transaction and does not issue its own
            # BEGIN before the following writes; commit and rollback work
            # as usual.
            connection.exec_driver_sql("BEGIN IMMEDIATE")

        connection.info[_IMMEDIATE_ACTIVE_KEY] = immediate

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


def begin_immediate_transaction(session: Session) -> None:
    """Open the session's transaction with SQLite BEGIN IMMEDIATE.

    Used by the operations that check the database and then write
    (application, plan creation, approval): the write lock is taken
    before the checks, so a concurrent writer either waits for the commit
    and then sees the new state, or fails with "database is locked" after
    the engine lock timeout. The session must not have started a
    transaction yet, otherwise its earlier reads were not protected.
    """
    if session.in_transaction():
        raise RuntimeError(
            "BEGIN IMMEDIATE must open the transaction; the session is "
            "already in a transaction"
        )

    connection = session.connection(
        execution_options={_BEGIN_IMMEDIATE_OPTION: True}
    )

    if connection.info.get(_IMMEDIATE_ACTIVE_KEY) is not True:
        session.rollback()
        raise RuntimeError(
            "The engine does not support BEGIN IMMEDIATE; create it with "
            "create_sqlite_engine"
        )


_DATABASE_SUFFIXES = frozenset({".db", ".sqlite", ".sqlite3"})

# Database header (https://sqlite.org/fileformat.html#the_database_header):
# 16-byte magic string, then bytes 18 and 19 are the file format write and
# read versions, both 2 when the journal mode is WAL.
_SQLITE_MAGIC = b"SQLite format 3\x00"
_WAL_FORMAT_VERSION = 2


class DatabaseJournalModeError(ValueError):
    """Raised when a read-only component is given a database in WAL mode."""


def uses_wal_journal(path: Path) -> bool:
    """Return whether the file header marks the database as WAL.

    The header is read as plain bytes: asking SQLite (PRAGMA journal_mode)
    would already create the -wal and -shm files next to the database.
    """
    with path.open("rb") as database_file:
        header = database_file.read(20)

    return (
        len(header) == 20
        and header.startswith(_SQLITE_MAGIC)
        and _WAL_FORMAT_VERSION in (header[18], header[19])
    )


def _require_rollback_journal(path: Path) -> None:
    if uses_wal_journal(path):
        raise DatabaseJournalModeError(
            "Database uses the WAL journal mode, which a read-only "
            "component cannot open without creating files next to it"
        )


# Authorizer of the read-only connections: SQLite asks it about every
# action of a statement while preparing it, so a denied action never runs.
# Allowed: reading tables (SELECT, READ, WITH RECURSIVE), calling SQL
# functions, plain transactions and the read-only pragmas SQLAlchemy uses
# to inspect the schema. Everything else (ATTACH and DETACH, INSERT,
# UPDATE, DELETE, CREATE, DROP, ALTER, setting a pragma, savepoints) is
# denied: the statement fails with "not authorized".
_ALLOWED_READ_ACTIONS = frozenset(
    {
        sqlite3.SQLITE_SELECT,
        sqlite3.SQLITE_READ,
        sqlite3.SQLITE_FUNCTION,
        sqlite3.SQLITE_RECURSIVE,
        sqlite3.SQLITE_TRANSACTION,
    }
)
# Pragmas that take a table or index name and only describe the schema.
_SCHEMA_PRAGMAS = frozenset(
    {
        "table_info",
        "table_xinfo",
        "table_list",
        "index_list",
        "index_info",
        "index_xinfo",
        "foreign_key_list",
    }
)
# Settings that may be read, never changed: SQLAlchemy reads
# read_uncommitted to report the isolation level.
_READABLE_SETTING_PRAGMAS = frozenset({"read_uncommitted", "query_only"})


def _read_only_authorizer(
    action: int,
    argument_1: str | None,
    argument_2: str | None,
    _database_name: str | None,
    _trigger_or_view: str | None,
) -> int:
    """Allow reads only; see _ALLOWED_READ_ACTIONS."""
    if action in _ALLOWED_READ_ACTIONS:
        return sqlite3.SQLITE_OK

    if action == sqlite3.SQLITE_PRAGMA and argument_1 is not None:
        pragma = argument_1.lower()

        if pragma in _SCHEMA_PRAGMAS or (
            pragma in _READABLE_SETTING_PRAGMAS and argument_2 is None
        ):
            return sqlite3.SQLITE_OK

    return sqlite3.SQLITE_DENY


def create_readonly_sqlite_engine(database_path: str) -> Engine:
    """Create an engine that can only read an existing SQLite file.

    The file is opened with the SQLite URI option mode=ro: every write
    is refused by SQLite itself, whatever the calling code does. The
    file is never created and the schema is never touched. A database
    in WAL mode is refused before SQLite opens it, because reading it
    would create the -wal and -shm files next to it. Each connection has
    an authorizer that denies every action other than reading, ATTACH
    included (which would otherwise create a new file).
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

    _require_rollback_journal(path)

    read_only_uri = f"{path.as_uri()}?mode=ro"

    def connect() -> sqlite3.Connection:
        # Checked again for every connection: a writer may have changed
        # the mode after start-up.
        _require_rollback_journal(path)
        connection = sqlite3.connect(
            read_only_uri,
            uri=True,
            check_same_thread=False,
        )
        # Second barrier inside the connection: no statement may write.
        connection.execute("PRAGMA query_only=ON")
        # Third barrier, set after the pragma above (which it would deny):
        # only reads are authorised.
        connection.set_authorizer(_read_only_authorizer)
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