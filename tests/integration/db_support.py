"""Database helpers shared by the integration tests."""

from sqlalchemy import Engine
from sqlalchemy.orm import Session


def close_test_context(
    session: Session,
    engine: Engine,
) -> None:
    """Close the session and release the in-memory database."""
    session.close()
    engine.dispose()
