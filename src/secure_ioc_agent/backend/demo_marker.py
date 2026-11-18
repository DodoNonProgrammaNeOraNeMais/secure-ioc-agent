"""Marker of a demonstration database.

Only ``seed_console_demo`` writes it. The simulator, which can write
customer replies from authorized contacts, refuses to start on a database
without it, so that it cannot be pointed at real data by mistake.

The table belongs to its own ``MetaData``: ``create_database_schema``
never creates it, and no system component reads it.

The marker also carries a random identifier chosen when the database is
created. The simulator keeps the simulated mailbox of each database in a
folder named after it, so two demonstration databases never share their
messages, even when they have the same file name or one is renamed.
Markers written before the identifier existed have none: such a database
must be created again.
"""

import re
import secrets
from datetime import datetime

from sqlalchemy import (
    Column,
    DateTime,
    Engine,
    Integer,
    MetaData,
    String,
    Table,
    inspect,
    select,
)
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

DEMO_MARKER_TABLE = "demo_database_marker"
DEMO_MARKER_VALUE = "seed_console_demo"
DATABASE_ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")

_metadata = MetaData()
_marker = Table(
    DEMO_MARKER_TABLE,
    _metadata,
    Column("id", Integer, primary_key=True),
    Column("created_by", String(40), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("database_id", String(32), nullable=True),
)


def new_database_id() -> str:
    """Return 128 random bits as 32 lowercase hexadecimal characters."""
    return secrets.token_hex(16)


def mark_demo_database(
    session: Session,
    at_time: datetime,
    database_id: str | None = None,
) -> str:
    """Create the marker table and its single row; return the database ID."""
    identifier = database_id if database_id is not None else new_database_id()

    if DATABASE_ID_PATTERN.fullmatch(identifier) is None:
        raise ValueError("Database ID must be 32 lowercase hexadecimal digits")

    connection = session.connection()
    _metadata.create_all(connection)
    connection.execute(
        _marker.insert().values(
            id=1,
            created_by=DEMO_MARKER_VALUE,
            created_at=at_time,
            database_id=identifier,
        )
    )

    return identifier


def demo_database_id(engine: Engine) -> str | None:
    """Return the identifier of a demonstration database, if it has one.

    None for a database without marker, with a marker written before the
    identifier existed, or with an identifier in the wrong format.
    """
    try:
        if not inspect(engine).has_table(DEMO_MARKER_TABLE):
            return None

        columns = {
            column["name"]
            for column in inspect(engine).get_columns(DEMO_MARKER_TABLE)
        }

        if "database_id" not in columns:
            return None

        with engine.connect() as connection:
            row = connection.execute(
                select(_marker.c.created_by, _marker.c.database_id).where(
                    _marker.c.id == 1
                )
            ).one_or_none()
    except SQLAlchemyError:
        return None

    if row is None or row.created_by != DEMO_MARKER_VALUE:
        return None

    identifier = row.database_id

    if not isinstance(identifier, str):
        return None

    return identifier if DATABASE_ID_PATTERN.fullmatch(identifier) else None


def is_demo_database(engine: Engine) -> bool:
    """Return whether the database was created by ``seed_console_demo``."""
    try:
        if not inspect(engine).has_table(DEMO_MARKER_TABLE):
            return False

        with engine.connect() as connection:
            value = connection.execute(
                select(_marker.c.created_by).where(_marker.c.id == 1)
            ).scalar_one_or_none()
    except SQLAlchemyError:
        return False

    return value == DEMO_MARKER_VALUE
