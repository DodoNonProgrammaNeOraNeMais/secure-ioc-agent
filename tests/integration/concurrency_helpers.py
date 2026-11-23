"""Shared setup for the concurrent plan-application tests.

Two approved plans are created on the same version of REQ-0001 of the
demo database: a block of the IP address (from MSG-0001) and an
exception for the same IP address (from a later message of the same
authorised contact that asks for it). Applied one after the other, the
second one is refused; applied concurrently they must behave the same.
"""

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, event, func, select
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.backend.approval_service import record_plan_approval
from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.decision_plans import DecisionPlan
from secure_ioc_agent.backend.models import (
    IndicatorRecord,
    ReceivedMessage,
    ValidationRequest,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.backend.security_lists import (
    BlocklistEntry,
    ExceptionEntry,
)
from secure_ioc_agent.cli.seed_demo import IPV4_VALUE, SHA256_VALUE, seed_demo_database
from secure_ioc_agent.harness.routing_mcp_executor import (
    RoutingMcpToolExecutor,
    create_routing_executor,
)
from secure_ioc_agent.mcp_server.read_stdio import build_database_url
from secure_ioc_agent.mcp_server.segregated_servers import create_segregated_servers

CONTACT = "security@resegoneretail.example"
EXCEPTION_FOR_IP_BODY = (
    f"Per l'indirizzo {IPV4_VALUE} vi chiediamo un'eccezione: è il server "
    f"di posta del nostro fornitore. Il file {SHA256_VALUE} invece "
    "bloccatelo pure."
)


@dataclass(frozen=True, slots=True)
class ApprovedPlan:
    """Arguments of apply_approved_decision_plan for one approved plan."""

    plan_id: str
    approval_id: str
    payload_hash: str

    def tool_arguments(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "approval_id": self.approval_id,
            "approved_payload_hash": self.payload_hash,
        }


@dataclass(frozen=True, slots=True)
class ListState:
    """Database rows that decide whether the outcome is consistent."""

    request_version: int
    plan_statuses: dict[str, str]
    ip_blocked: int
    ip_excepted: int

    @property
    def applied_count(self) -> int:
        return sum(
            1 for status in self.plan_statuses.values() if status == "APPLIED"
        )

    def is_consistent(self) -> bool:
        """At most one plan per version, never block and exception together."""
        return (
            self.applied_count <= 1
            and self.request_version == 1 + self.applied_count
            and not (self.ip_blocked > 0 and self.ip_excepted > 0)
        )


def seeded_engine(database_path: Path) -> Engine:
    """Create the demo database at the given path."""
    engine = create_sqlite_engine(build_database_url(str(database_path)))
    create_database_schema(engine)
    seed_demo_database(create_session_factory(engine))

    return engine


def mcp_executor(
    session_factory: sessionmaker[Session],
) -> RoutingMcpToolExecutor:
    """Route tool calls to the real segregated in-process MCP servers."""
    return create_routing_executor(
        create_segregated_servers(session_factory).tool_routes()
    )


def create_contradictory_pair(
    session_factory: sessionmaker[Session],
) -> tuple[ApprovedPlan, ApprovedPlan]:
    """Create and approve a block and an exception for the same IP."""
    executor = mcp_executor(session_factory)

    with session_factory() as session:
        session.add(
            ReceivedMessage(
                id="MSG-ECCIP",
                request_id="REQ-0001",
                sender=CONTACT,
                subject="Risposta alla richiesta REQ-0001",
                body_text=EXCEPTION_FOR_IP_BODY,
                source_hash="e" * 64,
                received_at=datetime(2026, 11, 9, 9, 0, tzinfo=UTC),
            )
        )
        session.commit()

    plans = []

    for message_id, action, approval_id in (
        ("MSG-0001", "BLOCK", "APR-A"),
        ("MSG-ECCIP", "EXCEPTION", "APR-B"),
    ):
        result = executor.execute(
            "create_decision_plan",
            {
                "message_id": message_id,
                "request_id": "REQ-0001",
                "decisions": [
                    {
                        "indicator_type": "IPV4",
                        "normalized_value": IPV4_VALUE,
                        "action": action,
                    }
                ],
            },
        )
        assert result.success, result.content
        structured = result.structured_content
        assert structured is not None
        plan_id = structured["plan_id"]
        payload_hash = structured["payload_hash"]

        with session_factory() as session:
            record_plan_approval(
                session=session,
                approval_id=approval_id,
                plan_id=plan_id,
                approved_payload_hash=payload_hash,
                operator_id="OP-TEST",
                decision="APPROVA",
                decided_at=datetime.now(UTC),
            )
            session.commit()

        plans.append(ApprovedPlan(str(plan_id), approval_id, str(payload_hash)))

    return plans[0], plans[1]


def read_list_state(session_factory: sessionmaker[Session]) -> ListState:
    """Read the request version, plan statuses and the IP list entries."""
    with session_factory() as session:
        request = session.get(ValidationRequest, "REQ-0001")
        assert request is not None
        statuses = {
            plan.id: plan.status.value
            for plan in session.scalars(
                select(DecisionPlan).where(DecisionPlan.request_id == "REQ-0001")
            )
        }
        ip_id = session.scalar(
            select(IndicatorRecord.id).where(
                IndicatorRecord.normalized_value == IPV4_VALUE
            )
        )
        blocked = session.scalar(
            select(func.count())
            .select_from(BlocklistEntry)
            .where(
                BlocklistEntry.active.is_(True),
                BlocklistEntry.indicator_id == ip_id,
            )
        )
        excepted = session.scalar(
            select(func.count())
            .select_from(ExceptionEntry)
            .where(
                ExceptionEntry.active.is_(True),
                ExceptionEntry.indicator_id == ip_id,
            )
        )

        return ListState(
            request_version=request.version,
            plan_statuses=statuses,
            ip_blocked=blocked or 0,
            ip_excepted=excepted or 0,
        )


class StatementRecorder:
    """Record the SQL statements sent by an engine, in order."""

    def __init__(self, engine: Engine) -> None:
        self.statements: list[str] = []
        event.listen(engine, "before_cursor_execute", self._record)

    def _record(self, *arguments: Any) -> None:
        self.statements.append(" ".join(str(arguments[2]).split()).upper())

    def assert_checked_under_lock(self, checked_table: str) -> None:
        """Every write follows BEGIN IMMEDIATE and a read of the table."""
        writes = [
            index
            for index, statement in enumerate(self.statements)
            if statement.startswith(("INSERT", "UPDATE", "DELETE"))
        ]
        assert writes, self.statements

        begins = [
            index
            for index, statement in enumerate(self.statements)
            if statement == "BEGIN IMMEDIATE"
        ]
        assert begins, self.statements
        first_begin = begins[0]
        assert writes[0] > first_begin, self.statements

        before_write = self.statements[first_begin:writes[0]]
        assert any(
            statement.startswith("SELECT") and f"FROM {checked_table}" in statement
            for statement in before_write
        ), self.statements
