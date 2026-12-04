"""Central registration and creation of the complete database schema."""

from sqlalchemy import Engine, inspect

from secure_ioc_agent.backend.database import (
    build_database_url,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.decision_plans import DecisionPlan
from secure_ioc_agent.backend.models import (
    Base,
    Customer,
    CustomerContact,
    IndicatorRecord,
    ReceivedMessage,
    RequestEmail,
    RequestIndicator,
    ValidationRequest,
)
from secure_ioc_agent.backend.plan_approvals import PlanApproval
from secure_ioc_agent.backend.security_lists import (
    BlocklistEntry,
    ExceptionEntry,
)

_REGISTERED_MODELS = (
    Customer,
    CustomerContact,
    ValidationRequest,
    IndicatorRecord,
    RequestIndicator,
    ReceivedMessage,
    RequestEmail,
    BlocklistEntry,
    ExceptionEntry,
    DecisionPlan,
    PlanApproval,
)


def create_database_schema(engine: Engine) -> None:
    """Create the complete relational schema on the supplied engine.

    Only missing tables are created: on a database created by an earlier
    version, the tables added since then (``request_emails``) appear at
    the first start of the agent, of an MCP server, of approve_plan or of
    the simulator, and no existing row is touched.
    """
    if len(_REGISTERED_MODELS) != 11:
        raise RuntimeError(
            "Database model registry is incomplete"
        )

    Base.metadata.create_all(engine)


# Tables read by the tools of the read MCP server. That server never
# creates tables: it only checks that these exist (see require_tables).
READ_SERVER_TABLES = frozenset(
    model.__tablename__
    for model in (
        Customer,
        CustomerContact,
        ValidationRequest,
        IndicatorRecord,
        RequestIndicator,
        ReceivedMessage,
        BlocklistEntry,
        ExceptionEntry,
    )
)


class DatabaseSchemaError(RuntimeError):
    """Raised when a database lacks tables that a component needs."""


def create_schema_engine(database_path: object) -> Engine:
    """Open a writable SQLite database and create any missing table."""
    engine = create_sqlite_engine(build_database_url(database_path))
    create_database_schema(engine)

    return engine


def require_tables(engine: Engine, tables: frozenset[str]) -> None:
    """Check that every table exists; never create or change anything."""
    existing = set(inspect(engine).get_table_names())
    missing = sorted(tables - existing)

    if missing:
        raise DatabaseSchemaError(
            "Database schema is incomplete: missing tables "
            + ", ".join(missing)
        )