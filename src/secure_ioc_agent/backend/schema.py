"""Central registration and creation of the complete database schema."""

from sqlalchemy import Engine

from secure_ioc_agent.backend.decision_plans import DecisionPlan
from secure_ioc_agent.backend.models import (
    Base,
    Customer,
    CustomerContact,
    IndicatorRecord,
    ReceivedMessage,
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
    BlocklistEntry,
    ExceptionEntry,
    DecisionPlan,
    PlanApproval,
)


def create_database_schema(engine: Engine) -> None:
    """Create the complete relational schema on the supplied engine."""
    if len(_REGISTERED_MODELS) != 10:
        raise RuntimeError(
            "Database model registry is incomplete"
        )

    Base.metadata.create_all(engine)