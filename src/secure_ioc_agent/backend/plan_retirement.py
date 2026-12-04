"""Retirement of plans that can no longer be applied."""

import json

from sqlalchemy.orm import Session

from secure_ioc_agent.backend.customer_intent import (
    assess_customer_intent,
    exception_refusal,
)
from secure_ioc_agent.backend.decision_plan_service import PlanOperationAction
from secure_ioc_agent.backend.decision_plans import (
    DecisionPlan,
    DecisionPlanStatus,
)
from secure_ioc_agent.backend.models import ReceivedMessage, ValidationRequest
from secure_ioc_agent.backend.plan_operations import is_legacy_plan_payload
from secure_ioc_agent.backend.request_lifecycle import OPEN_REQUEST_STATUSES
from secure_ioc_agent.ingestion.indicator import Indicator
from secure_ioc_agent.ingestion.indicator_validator import (
    IndicatorValidationError,
)


def _has_unrequested_exception(
    session: Session,
    plan: DecisionPlan,
) -> bool:
    """Return whether the stored message refuses one of the exceptions."""
    message = session.get(ReceivedMessage, plan.message_id)

    if message is None:
        return False

    try:
        payload = json.loads(plan.payload_json)
    except (ValueError, RecursionError):
        return False

    operations = (
        payload.get("operations") if isinstance(payload, dict) else None
    )

    for operation in operations if isinstance(operations, list) else []:
        if (
            not isinstance(operation, dict)
            or operation.get("action")
            != PlanOperationAction.ADD_TO_EXCEPTION_LIST.value
        ):
            continue

        try:
            indicator = Indicator.from_raw(
                indicator_type=str(operation.get("indicator_type")),
                value=str(operation.get("normalized_value")),
            )
        except IndicatorValidationError:
            continue

        if exception_refusal(
            indicator,
            assess_customer_intent(message.body_text, indicator),
        ) is not None:
            return True

    return False


def retire_stale_plan(
    session: Session,
    plan_id: str,
) -> bool:
    """Mark an approved plan FAILED when it can never be applied.

    That is the case when its request version has changed, the request
    is no longer open, the plan uses the previous format with a
    model-written reason or one of its exceptions is not requested by the
    stored message (the label is deterministic and the message does not
    change); leaving it APPROVED would only keep an unusable plan in the
    approval queue.
    """
    plan = session.get(
        DecisionPlan,
        plan_id,
    )

    if plan is None or plan.status is not DecisionPlanStatus.APPROVED:
        return False

    validation_request = session.get(
        ValidationRequest,
        plan.request_id,
    )

    if (
        not is_legacy_plan_payload(plan.payload_json)
        and validation_request is not None
        and validation_request.version == plan.request_version
        and validation_request.status in OPEN_REQUEST_STATUSES
        and not _has_unrequested_exception(session, plan)
    ):
        return False

    plan.status = DecisionPlanStatus.FAILED
    session.flush()

    return True
