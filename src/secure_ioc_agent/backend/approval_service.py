"""Human approval and single-use authorization for decision plans."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from functools import partial
from typing import Any, cast

from sqlalchemy import select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.decision_plan_service import (
    verify_decision_plan_integrity,
)
from secure_ioc_agent.backend.decision_plans import (
    DecisionPlan,
    DecisionPlanStatus,
)
from secure_ioc_agent.backend.models import ValidationRequest
from secure_ioc_agent.backend.plan_approvals import (
    PlanApproval,
    PlanApprovalStatus,
)
from secure_ioc_agent.checks import as_utc, require_aware_utc, require_sha256_hex, require_text

APPROVAL_TTL_SECONDS = 300


class HumanApprovalDecision(StrEnum):
    """Accepted explicit human responses."""

    APPROVE = "APPROVA"
    DENY = "NEGA"


class PlanApprovalError(ValueError):
    """Raised when approval cannot be safely recorded or consumed."""


_require_text = partial(require_text, error=PlanApprovalError)
_require_aware_datetime = partial(require_aware_utc, error=PlanApprovalError)
_validate_payload_hash = partial(
    require_sha256_hex, field_name="Payload hash", error=PlanApprovalError
)


class PlanApprovalExpiredError(PlanApprovalError):
    """Raised when a granted approval is used after its expiry."""


@dataclass(frozen=True, slots=True)
class PlanApprovalDetails:
    """Immutable result of an explicit human decision."""

    approval_id: str
    plan_id: str
    payload_hash: str
    operator_id: str
    status: PlanApprovalStatus
    created_at: datetime
    expires_at: datetime
    used_at: datetime | None


def record_plan_approval(
    session: Session,
    approval_id: object,
    plan_id: object,
    approved_payload_hash: object,
    operator_id: object,
    decision: object,
    decided_at: object,
) -> PlanApprovalDetails:
    """Record an explicit human approval or denial for one plan."""
    validated_approval_id = _require_text(
        approval_id,
        field_name="Approval ID",
    )
    validated_plan_id = _require_text(
        plan_id,
        field_name="Plan ID",
    )
    validated_payload_hash = _validate_payload_hash(
        approved_payload_hash
    )
    validated_operator_id = _require_text(
        operator_id,
        field_name="Operator ID",
    )
    validated_decision = _validate_decision(decision)
    validated_decided_at = _require_aware_datetime(
        decided_at,
        field_name="Approval timestamp",
    )

    plan = session.get(
        DecisionPlan,
        validated_plan_id,
    )

    if plan is None:
        raise PlanApprovalError(
            f"Decision plan does not exist: {validated_plan_id}"
        )

    if plan.status is not DecisionPlanStatus.AWAITING_APPROVAL:
        raise PlanApprovalError(
            "Decision plan is not awaiting approval"
        )

    if not verify_decision_plan_integrity(plan):
        raise PlanApprovalError(
            "Decision plan payload integrity check failed"
        )

    validation_request = session.get(
        ValidationRequest,
        plan.request_id,
    )

    if (
        validation_request is None
        or validation_request.version != plan.request_version
    ):
        raise PlanApprovalError(
            "Validation request version has changed; the plan is stale"
        )

    if validated_payload_hash != plan.payload_hash:
        raise PlanApprovalError(
            "Approved payload hash does not match decision plan"
        )

    if session.get(PlanApproval, validated_approval_id) is not None:
        raise PlanApprovalError(
            f"Approval already exists: {validated_approval_id}"
        )

    existing_approval = session.scalar(
        select(PlanApproval).where(
            PlanApproval.plan_id == validated_plan_id
        )
    )

    if existing_approval is not None:
        raise PlanApprovalError(
            "Decision plan already has an approval decision"
        )

    approval_status = (
        PlanApprovalStatus.GRANTED
        if validated_decision is HumanApprovalDecision.APPROVE
        else PlanApprovalStatus.DENIED
    )

    plan.status = (
        DecisionPlanStatus.APPROVED
        if approval_status is PlanApprovalStatus.GRANTED
        else DecisionPlanStatus.DENIED
    )
    plan.approved_at = (
        validated_decided_at
        if approval_status is PlanApprovalStatus.GRANTED
        else None
    )

    approval = PlanApproval(
        id=validated_approval_id,
        plan_id=validated_plan_id,
        payload_hash=validated_payload_hash,
        operator_id=validated_operator_id,
        status=approval_status,
        created_at=validated_decided_at,
        expires_at=(
            validated_decided_at
            + timedelta(seconds=APPROVAL_TTL_SECONDS)
        ),
    )

    session.add(approval)
    session.flush()

    return _to_details(approval)


def consume_plan_approval(
    session: Session,
    approval_id: object,
    plan_id: object,
    approved_payload_hash: object,
    consumed_at: object,
) -> PlanApprovalDetails:
    """Consume a granted approval exactly once."""
    validated_approval_id = _require_text(
        approval_id,
        field_name="Approval ID",
    )
    validated_plan_id = _require_text(
        plan_id,
        field_name="Plan ID",
    )
    validated_payload_hash = _validate_payload_hash(
        approved_payload_hash
    )
    validated_consumed_at = _require_aware_datetime(
        consumed_at,
        field_name="Approval consumption timestamp",
    )

    approval = session.get(
        PlanApproval,
        validated_approval_id,
    )

    if approval is None:
        raise PlanApprovalError(
            f"Approval does not exist: {validated_approval_id}"
        )

    plan = session.get(
        DecisionPlan,
        validated_plan_id,
    )

    if plan is None:
        raise PlanApprovalError(
            f"Decision plan does not exist: {validated_plan_id}"
        )

    if approval.plan_id != validated_plan_id:
        raise PlanApprovalError(
            "Approval does not belong to decision plan"
        )

    if approval.payload_hash != validated_payload_hash:
        raise PlanApprovalError(
            "Approval payload hash does not match"
        )

    if plan.payload_hash != validated_payload_hash:
        raise PlanApprovalError(
            "Decision plan payload hash does not match approval"
        )

    if not verify_decision_plan_integrity(plan):
        raise PlanApprovalError(
            "Decision plan payload integrity check failed"
        )

    if approval.status is PlanApprovalStatus.DENIED:
        raise PlanApprovalError(
            "Approval was denied"
        )

    if approval.status is PlanApprovalStatus.USED:
        raise PlanApprovalError(
            "Approval was already used"
        )

    if approval.status is PlanApprovalStatus.EXPIRED:
        raise PlanApprovalExpiredError(
            "Approval has expired"
        )

    if approval.status is not PlanApprovalStatus.GRANTED:
        raise PlanApprovalError(
            "Approval is not granted"
        )

    if plan.status is not DecisionPlanStatus.APPROVED:
        raise PlanApprovalError(
            "Decision plan is not approved"
        )

    expires_at = as_utc(approval.expires_at)

    if validated_consumed_at >= expires_at:
        approval.status = PlanApprovalStatus.EXPIRED
        session.flush()

        raise PlanApprovalExpiredError(
            "Approval has expired"
        )

    # Conditional update: only one transaction can move GRANTED to USED,
    # even if two applications read the approval at the same time.
    update_result = cast(
        CursorResult[Any],
        session.execute(
            update(PlanApproval)
            .where(
                PlanApproval.id == validated_approval_id,
                PlanApproval.status == PlanApprovalStatus.GRANTED,
            )
            .values(
                status=PlanApprovalStatus.USED,
                used_at=validated_consumed_at,
            )
            .execution_options(synchronize_session="fetch")
        ),
    )

    if update_result.rowcount != 1:
        raise PlanApprovalError(
            "Approval was already used"
        )

    session.refresh(approval)

    return _to_details(approval)


def _validate_decision(
    raw_value: object,
) -> HumanApprovalDecision:
    """Validate an exact explicit approval response."""
    if not isinstance(raw_value, str):
        raise TypeError(
            "Approval decision must be a string"
        )

    try:
        return HumanApprovalDecision(raw_value)
    except ValueError as exc:
        raise PlanApprovalError(
            "Approval decision must be exactly APPROVA or NEGA"
        ) from exc


def _to_details(
    approval: PlanApproval,
) -> PlanApprovalDetails:
    """Convert one approval record to an immutable DTO."""
    return PlanApprovalDetails(
        approval_id=approval.id,
        plan_id=approval.plan_id,
        payload_hash=approval.payload_hash,
        operator_id=approval.operator_id,
        status=approval.status,
        created_at=as_utc(approval.created_at),
        expires_at=as_utc(approval.expires_at),
        used_at=(
            as_utc(approval.used_at)
            if approval.used_at is not None
            else None
        ),
    )


def expire_plan_approval(
    session: Session,
    approval_id: str,
    plan_id: str,
    at_time: datetime,
) -> bool:
    """Persist the expiry of a granted approval and of its approved plan.

    Called after a failed application so that the plan leaves the APPROVED
    state and the analyst can prepare a new plan for the same message.
    Returns whether anything was changed.
    """
    approval = session.get(
        PlanApproval,
        approval_id,
    )

    if (
        approval is None
        or approval.plan_id != plan_id
        or approval.status is not PlanApprovalStatus.GRANTED
        or at_time < as_utc(approval.expires_at)
    ):
        return False

    approval.status = PlanApprovalStatus.EXPIRED

    plan = session.get(
        DecisionPlan,
        plan_id,
    )

    if (
        plan is not None
        and plan.status is DecisionPlanStatus.APPROVED
    ):
        plan.status = DecisionPlanStatus.EXPIRED

    session.flush()

    return True
