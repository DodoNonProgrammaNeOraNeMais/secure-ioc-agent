"""Queries behind the pages of the operator console.

Everything shown to the operator is read from the database: operations,
hash and canonical payload are the stored ones, never values declared
by the model or sent by the browser.
"""

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.customer_statement import (
    CustomerStatement,
    statement_from_operation,
)
from secure_ioc_agent.backend.decision_plan_service import (
    verify_decision_plan_integrity,
)
from secure_ioc_agent.backend.decision_plans import (
    DecisionPlan,
    DecisionPlanStatus,
)
from secure_ioc_agent.backend.message_eligibility import indicators_cited_in
from secure_ioc_agent.backend.models import (
    Customer,
    ReceivedMessage,
    ValidationRequest,
)
from secure_ioc_agent.backend.plan_application_service import (
    is_legacy_plan_payload,
)
from secure_ioc_agent.backend.plan_approvals import PlanApproval
from secure_ioc_agent.checks import as_utc
from secure_ioc_agent.harness.intent_notices import IntentNotice
from secure_ioc_agent.ingestion.indicator_extractor import (
    IndicatorExtractionError,
)
from secure_ioc_agent.web.analyst_views import (
    INDICATOR_TYPE_LABELS,
    MAX_ROWS,
    MessageView,
    operation_intent_notice,
    plan_operations,
    sender_authorized,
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
    is_exception: bool
    statement: CustomerStatement | None
    valid_until: str | None
    proposed_action: str | None
    cited: bool
    notice: IntentNotice | None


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
    legacy_format: bool
    can_decide: bool
    message: MessageView | None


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

    stored_message = session.get(ReceivedMessage, plan.message_id)
    cited = _cited_keys(stored_message)
    proposed = _proposed_actions(session, plan.request_id)
    operations = []

    for operation in plan_operations(plan.payload_json):
        key = (
            str(operation.get("indicator_type")),
            str(operation.get("normalized_value")),
        )
        action = str(operation.get("action"))
        operations.append(
            OperationRow(
                action=action,
                value=key[1],
                type_label=INDICATOR_TYPE_LABELS.get(key[0], key[0]),
                is_exception=action == "ADD_TO_EXCEPTION_LIST",
                statement=statement_from_operation(operation),
                valid_until=_optional_text(operation.get("valid_until")),
                proposed_action=proposed.get(key),
                cited=key in cited,
                notice=operation_intent_notice(
                    operation,
                    (
                        stored_message.body_text
                        if stored_message is not None
                        else None
                    ),
                ),
            )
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
        operations=tuple(operations),
        integrity_ok=integrity_ok,
        legacy_format=is_legacy_plan_payload(plan.payload_json),
        can_decide=(
            integrity_ok
            and plan.status is DecisionPlanStatus.AWAITING_APPROVAL
        ),
        message=(
            MessageView(
                message_id=stored_message.id,
                sender=stored_message.sender,
                subject=stored_message.subject,
                body_text=stored_message.body_text,
                received_at=as_utc(stored_message.received_at),
                processing_status=stored_message.processing_status.value,
                sender_authorized=sender_authorized(
                    session,
                    stored_message.id,
                ),
            )
            if stored_message is not None
            else None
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


def _cited_keys(
    message: ReceivedMessage | None,
) -> set[tuple[str, str]]:
    """Return type and value of the indicators cited in one message.

    The same extraction that decides whether a message is eligible:
    defanged forms count as cited.
    """
    if message is None:
        return set()

    try:
        indicators = indicators_cited_in(message.body_text)
    except IndicatorExtractionError:
        return set()

    return {
        (indicator.indicator_type.value, str(indicator.value))
        for indicator in indicators
    }


def _proposed_actions(
    session: Session,
    request_id: str,
) -> dict[tuple[str, str], str]:
    """Return the action proposed to the customer for each indicator."""
    request = session.get(ValidationRequest, request_id)

    if request is None:
        return {}

    proposed: dict[tuple[str, str], str] = {}

    for link in request.indicator_links:
        indicator = link.indicator.to_indicator()
        proposed[
            (indicator.indicator_type.value, str(indicator.value))
        ] = link.proposed_action.value

    return proposed


def _optional_text(value: object) -> str | None:
    """Return a stored value as text, or None when absent."""
    if value is None or value == "":
        return None

    return str(value)
