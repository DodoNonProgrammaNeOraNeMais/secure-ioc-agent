from sqlalchemy import inspect

from secure_ioc_agent.backend.database import create_sqlite_engine
from secure_ioc_agent.backend.schema import create_database_schema

EXPECTED_TABLES = {
    "blocklist_entries",
    "customer_contacts",
    "customers",
    "decision_plans",
    "exception_entries",
    "indicators",
    "plan_approvals",
    "received_messages",
    "request_emails",
    "request_indicators",
    "validation_requests",
}


def test_creates_complete_database_schema() -> None:
    engine = create_sqlite_engine(
        "sqlite+pysqlite:///:memory:"
    )

    create_database_schema(engine)

    inspector = inspect(engine)
    actual_tables = set(inspector.get_table_names())

    assert actual_tables == EXPECTED_TABLES

    foreign_key_count = sum(
        len(inspector.get_foreign_keys(table_name))
        for table_name in actual_tables
    )
    check_constraint_count = sum(
        len(inspector.get_check_constraints(table_name))
        for table_name in actual_tables
    )

    assert foreign_key_count == 16
    assert check_constraint_count == 24

    engine.dispose()


def test_schema_creation_is_idempotent() -> None:
    engine = create_sqlite_engine(
        "sqlite+pysqlite:///:memory:"
    )

    create_database_schema(engine)
    create_database_schema(engine)

    inspector = inspect(engine)

    assert set(inspector.get_table_names()) == EXPECTED_TABLES

    engine.dispose()