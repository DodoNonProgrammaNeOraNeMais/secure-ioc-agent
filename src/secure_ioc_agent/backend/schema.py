"""Central registration and creation of the complete database schema."""

from sqlalchemy import Engine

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