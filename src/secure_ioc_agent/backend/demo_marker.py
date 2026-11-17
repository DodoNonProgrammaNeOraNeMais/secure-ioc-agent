"""Marker of a demonstration database.

Only ``seed_console_demo`` writes it. The simulator, which can write
customer replies from authorized contacts, refuses to start on a database
without it, so that it cannot be pointed at real data by mistake.

The table belongs to its own ``MetaData``: ``create_database_schema``
never creates it, and no system component reads it.
"""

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

_metadata = MetaData()
_marker = Table(
    DEMO_MARKER_TABLE,
    _metadata,
    Column("id", Integer, primary_key=True),
    Column("created_by", String(40), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
)


def mark_demo_database(session: Session, at_time: datetime) -> None:
    """Create the marker table and its single row in the session's database."""
    connection = session.connection()
    _metadata.create_all(connection)
    connection.execute(
        _marker.insert().values(
            id=1,
            created_by=DEMO_MARKER_VALUE,
            created_at=at_time,
        )
    )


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
