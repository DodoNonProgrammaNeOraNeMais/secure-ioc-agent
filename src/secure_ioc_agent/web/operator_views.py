"""Queries behind the pages of the operator console.

Everything shown to the operator is read from the database: operations,
hash and canonical payload are the stored ones, never values declared
by the model or sent by the browser.
"""

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.decision_plan_service import (
    verify_decision_plan_integrity,
)
from secure_ioc_agent.backend.decision_plans import (
    DecisionPlan,
    DecisionPlanStatus,
)
from secure_ioc_agent.backend.models import Customer
from secure_ioc_agent.backend.plan_approvals import PlanApproval
from secure_ioc_agent.web.analyst_views import (
    INDICATOR_TYPE_LABELS,
    MAX_ROWS,
    as_utc,
    plan_operations,
)

HASH_SUFFIX_LENGTH = 8


@dataclass(frozen=True, slots=True)
class PlanListRow:
    """One plan waiting for a decision."""

    plan_id: str
    customer_id: str
    customer_name: str
    operation_count: int
    created_at: datetime
    status: str


@dataclass(frozen=True, slots=True)
class OperationRow:
    """One stored operation of a plan."""

    action: str
    value: str
    type_label: str
    reason: str | None
    valid_until: str | None


@dataclass(frozen=True, slots=True)
class PlanDetailView:
    """One plan as stored, with the result of the integrity check."""

    plan_id: str
    request_id: str
    request_version: int
    message_id: str
    customer_id: str
    customer_name: str
    status: str
    created_at: datetime
    operation_count: int
    payload_json: str
    payload_hash: str
    hash_head: str
    hash_tail: str
    operations: tuple[OperationRow, ...]
    integrity_ok: bool
    can_decide: bool


@dataclass(frozen=True, slots=True)
class ApprovalView:
    """The decision recorded for one plan."""

    approval_id: str
    plan_id: str
    operator_id: str
    status: str
    payload_hash: str
    created_at: datetime
    expires_at: datetime
    used_at: datetime | None


def load_awaiting_plans(session: Session) -> list[PlanListRow]:
    """Return the plans in AWAITING_APPROVAL, oldest first."""
    plans = session.scalars(
        select(DecisionPlan)
        .where(DecisionPlan.status == DecisionPlanStatus.AWAITING_APPROVAL)
        .order_by(DecisionPlan.created_at, DecisionPlan.id)
        .limit(MAX_ROWS)
    )

    return [
        PlanListRow(
            plan_id=plan.id,
            customer_id=plan.customer_id,
            customer_name=_customer_name(session, plan.customer_id),
            operation_count=plan.operation_count,
            created_at=as_utc(plan.created_at),
            status=plan.status.value,
        )
        for plan in plans
    ]


def load_plan_detail(
    session: Session,
    plan_id: str,
) -> PlanDetailView | None:
    """Return one stored plan, whatever its state."""
    plan = session.get(DecisionPlan, plan_id)

    if plan is None:
        return None

    operations = tuple(
        OperationRow(
            action=str(operation.get("action")),
            value=str(operation.get("normalized_value")),
            type_label=INDICATOR_TYPE_LABELS.get(
                str(operation.get("indicator_type")),
                str(operation.get("indicator_type")),
            ),
            reason=_optional_text(operation.get("reason")),
            valid_until=_optional_text(operation.get("valid_until")),
        )
        for operation in plan_operations(plan.payload_json)
    )
    integrity_ok = (
        verify_decision_plan_integrity(plan)
        and len(operations) == plan.operation_count
    )

    return PlanDetailView(
        plan_id=plan.id,
        request_id=plan.request_id,
        request_version=plan.request_version,
        message_id=plan.message_id,
        customer_id=plan.customer_id,
        customer_name=_customer_name(session, plan.customer_id),
        status=plan.status.value,
        created_at=as_utc(plan.created_at),
        operation_count=plan.operation_count,
        payload_json=plan.payload_json,
        payload_hash=plan.payload_hash,
        hash_head=plan.payload_hash[:-HASH_SUFFIX_LENGTH],
        hash_tail=plan.payload_hash[-HASH_SUFFIX_LENGTH:],
        operations=operations,
        integrity_ok=integrity_ok,
        can_decide=(
            integrity_ok
            and plan.status is DecisionPlanStatus.AWAITING_APPROVAL
        ),
    )


def load_plan_approval(
    session: Session,
    plan_id: str,
) -> ApprovalView | None:
    """Return the decision recorded for one plan, if any."""
    approval = session.scalar(
        select(PlanApproval).where(PlanApproval.plan_id == plan_id)
    )

    if approval is None:
        return None

    return ApprovalView(
        approval_id=approval.id,
        plan_id=approval.plan_id,
        operator_id=approval.operator_id,
        status=approval.status.value,
        payload_hash=approval.payload_hash,
        created_at=as_utc(approval.created_at),
        expires_at=as_utc(approval.expires_at),
        used_at=(
            as_utc(approval.used_at)
            if approval.used_at is not None
            else None
        ),
    )


def _customer_name(
    session: Session,
    customer_id: str,
) -> str:
    """Return the stored name of one customer."""
    customer = session.get(Customer, customer_id)

    return customer.name if customer is not None else customer_id


def _optional_text(value: object) -> str | None:
    """Return a stored value as text, or None when absent."""
    if value is None or value == "":
        return None

    return str(value)
