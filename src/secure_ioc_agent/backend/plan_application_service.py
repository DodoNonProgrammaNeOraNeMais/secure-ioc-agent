"""Atomic application of explicitly approved decision plans."""

import json
from dataclasses import dataclass
from datetime import datetime
from functools import partial
from typing import Any, cast
from uuid import uuid4

from sqlalchemy import CursorResult, select, update
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.approval_service import (
    consume_plan_approval,
)
from secure_ioc_agent.backend.customer_intent import (
    assess_customer_intent,
    exception_refusal,
)
from secure_ioc_agent.backend.customer_statement import (
    extract_customer_statement,
)
from secure_ioc_agent.backend.decision_plan_service import (
    PlanOperationAction,
    verify_decision_plan_integrity,
)
from secure_ioc_agent.backend.decision_plans import (
    DecisionPlan,
    DecisionPlanStatus,
)
from secure_ioc_agent.backend.models import (
    IndicatorRecord,
    MessageProcessingStatus,
    ReceivedMessage,
    RequestIndicator,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.plan_operations import (
    ParsedPlanOperation,
    PlanApplicationError,
    parse_plan_payload,
)
from secure_ioc_agent.backend.request_lifecycle import (
    OPEN_REQUEST_STATUSES,
    change_request_status,
)
from secure_ioc_agent.backend.security_lists import (
    BlocklistEntry,
    ExceptionEntry,
)
from secure_ioc_agent.checks import as_utc, require_aware_utc, require_sha256_hex, require_text
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType
from secure_ioc_agent.ingestion.indicator_validator import (
    IndicatorValidationError,
)

_require_text = partial(require_text, error=PlanApplicationError)
_require_aware_datetime = partial(
    require_aware_utc,
    field_name="Application timestamp",
    error=PlanApplicationError,
)
_validate_payload_hash = partial(
    require_sha256_hex, field_name="Payload hash", error=PlanApplicationError
)


@dataclass(frozen=True, slots=True)
class AppliedOperationDetails:
    """Immutable result of one applied security-list operation."""

    entry_id: str
    indicator_id: str
    indicator_type: IndicatorType
    normalized_value: str
    action: PlanOperationAction


@dataclass(frozen=True, slots=True)
class PlanApplicationResult:
    """Immutable result of a successfully applied decision plan."""

    plan_id: str
    approval_id: str
    request_id: str
    customer_id: str
    new_request_version: int
    applied_at: datetime
    operations: tuple[AppliedOperationDetails, ...]
    # Status of the request after the application, and whether this
    # application closed it.
    request_status: str = ValidationRequestStatus.AWAITING_RESPONSE.value
    request_closed: bool = False


def apply_approved_decision_plan(
    session: Session,
    plan_id: object,
    approval_id: object,
    approved_payload_hash: object,
    applied_at: object,
) -> PlanApplicationResult:
    """Apply all operations or leave transaction rollback to the caller."""
    validated_plan_id = _require_text(
        plan_id,
        field_name="Plan ID",
    )
    validated_approval_id = _require_text(
        approval_id,
        field_name="Approval ID",
    )
    validated_payload_hash = _validate_payload_hash(
        approved_payload_hash
    )
    validated_applied_at = _require_aware_datetime(
        applied_at
    )

    plan = session.get(
        DecisionPlan,
        validated_plan_id,
    )

    if plan is None:
        raise PlanApplicationError(
            f"Decision plan does not exist: {validated_plan_id}"
        )

    if plan.status is not DecisionPlanStatus.APPROVED:
        raise PlanApplicationError(
            "Decision plan is not approved"
        )

    if plan.payload_hash != validated_payload_hash:
        raise PlanApplicationError(
            "Decision plan payload hash does not match"
        )

    if not verify_decision_plan_integrity(plan):
        raise PlanApplicationError(
            "Decision plan payload integrity check failed"
        )

    validation_request = session.get(
        ValidationRequest,
        plan.request_id,
    )

    if validation_request is None:
        raise PlanApplicationError(
            "Validation request no longer exists"
        )

    if validation_request.customer_id != plan.customer_id:
        raise PlanApplicationError(
            "Decision plan customer does not match request"
        )

    if validation_request.version != plan.request_version:
        raise PlanApplicationError(
            "Validation request version has changed"
        )

    # Checked again here, inside the application transaction: the request
    # may have been closed after the plan was created or approved.
    if validation_request.status not in OPEN_REQUEST_STATUSES:
        raise PlanApplicationError(
            "Validation request is not open for decisions: "
            f"{validation_request.status.value}"
        )

    message = session.get(
        ReceivedMessage,
        plan.message_id,
    )

    if message is None:
        raise PlanApplicationError(
            "Received message no longer exists"
        )

    if message.request_id != plan.request_id:
        raise PlanApplicationError(
            "Received message does not belong to decision plan request"
        )

    operations = parse_plan_payload(plan)

    if len(operations) != plan.operation_count:
        raise PlanApplicationError(
            "Decision plan operation count does not match payload"
        )

    for operation in operations:
        _require_statement_matches_message(plan, message, operation)

    resolved_operations = tuple(
        _resolve_operation(
            session=session,
            plan=plan,
            operation=operation,
            applied_at=validated_applied_at,
        )
        for operation in operations
    )

    consume_plan_approval(
        session=session,
        approval_id=validated_approval_id,
        plan_id=validated_plan_id,
        approved_payload_hash=validated_payload_hash,
        consumed_at=validated_applied_at,
    )

    # Conditional update right after the first write: if another
    # application changed the version after the check above, nothing of
    # this one is kept (the caller rolls back the whole transaction).
    _increment_request_version(
        session=session,
        validation_request=validation_request,
        expected_version=plan.request_version,
    )

    applied_operations = tuple(
        _persist_operation(
            session=session,
            plan=plan,
            operation=operation,
            indicator=indicator,
            applied_at=validated_applied_at,
        )
        for operation, indicator in resolved_operations
    )

    plan.status = DecisionPlanStatus.APPLIED
    plan.applied_at = validated_applied_at

    message.processing_status = MessageProcessingStatus.PROCESSED

    session.flush()

    # Same transaction: the request is closed together with the lists, or
    # not at all.
    request_closed = _every_indicator_decided(session, validation_request)

    if request_closed:
        change_request_status(
            validation_request,
            ValidationRequestStatus.CLOSED,
        )
        session.flush()

    return PlanApplicationResult(
        plan_id=plan.id,
        approval_id=validated_approval_id,
        request_id=plan.request_id,
        customer_id=plan.customer_id,
        new_request_version=validation_request.version,
        applied_at=validated_applied_at,
        operations=applied_operations,
        request_status=validation_request.status.value,
        request_closed=request_closed,
    )


def _increment_request_version(
    session: Session,
    validation_request: ValidationRequest,
    expected_version: int,
) -> None:
    """Increase the request version only if it is still the expected one."""
    update_result = cast(
        CursorResult[Any],
        session.execute(
            update(ValidationRequest)
            .where(
                ValidationRequest.id == validation_request.id,
                ValidationRequest.version == expected_version,
            )
            .values(version=ValidationRequest.version + 1)
            .execution_options(synchronize_session=False)
        ),
    )

    if update_result.rowcount != 1:
        raise PlanApplicationError(
            "Validation request version has changed"
        )

    session.refresh(validation_request, attribute_names=["version"])


def _every_indicator_decided(
    session: Session,
    validation_request: ValidationRequest,
) -> bool:
    """Return whether every indicator has an applied block or exception.

    All the applied plans of the request count, the current one
    included (already flushed as APPLIED). Pending indicators never
    appear among the operations of a plan, so one of them, or an
    indicator without any decision, keeps the request open.
    """
    requested = {
        (link.indicator.indicator_type.value, link.indicator.normalized_value)
        for link in validation_request.indicator_links
    }

    if not requested:
        return False

    decided: set[tuple[str, str]] = set()
    applied_plans = session.scalars(
        select(DecisionPlan).where(
            DecisionPlan.request_id == validation_request.id,
            DecisionPlan.status == DecisionPlanStatus.APPLIED,
        )
    )

    for applied_plan in applied_plans:
        decided |= _applied_indicator_keys(applied_plan.payload_json)

    return requested <= decided


def _applied_indicator_keys(payload_json: str) -> set[tuple[str, str]]:
    """Return type and value of the operations of a stored plan.

    Read leniently: a plan applied in an earlier format still counts,
    and an unreadable payload simply contributes nothing, so the
    request stays open rather than the application failing.
    """
    try:
        payload = json.loads(payload_json)
    except (ValueError, RecursionError):
        return set()

    operations = payload.get("operations") if isinstance(payload, dict) else None

    if not isinstance(operations, list):
        return set()

    actions = {action.value for action in PlanOperationAction}

    return {
        (operation["indicator_type"], operation["normalized_value"])
        for operation in operations
        if isinstance(operation, dict)
        and operation.get("action") in actions
        and isinstance(operation.get("indicator_type"), str)
        and isinstance(operation.get("normalized_value"), str)
    }


def _require_statement_matches_message(
    plan: DecisionPlan,
    message: ReceivedMessage,
    operation: ParsedPlanOperation,
) -> None:
    """Check the stored quotation and request against the message again.

    The quotation must come from the plan's own message and be exactly
    what the extraction returns today: a payload edited together with its
    hash still cannot attribute words to the customer. The exception must
    still be explicitly requested by that message (``customer_intent``).
    """
    statement = operation.customer_statement

    if statement is None:
        return

    if statement.message_id != plan.message_id:
        raise PlanApplicationError(
            "Customer statement does not come from the plan message"
        )

    try:
        indicator = Indicator.from_raw(
            indicator_type=operation.indicator_type.value,
            value=operation.normalized_value,
        )
    except IndicatorValidationError as exc:
        raise PlanApplicationError(
            "Decision plan operation has invalid IOC value"
        ) from exc

    if extract_customer_statement(message.body_text, indicator) != (
        statement.text
    ):
        raise PlanApplicationError(
            "Customer statement does not match the received message"
        )

    # Recomputed from the stored message, like the quotation: the rule
    # holds for plans created before it and for any edited payload.
    refusal = exception_refusal(
        indicator,
        assess_customer_intent(message.body_text, indicator),
    )

    if refusal is not None:
        raise PlanApplicationError(refusal)

def _resolve_operation(
    session: Session,
    plan: DecisionPlan,
    operation: ParsedPlanOperation,
    applied_at: datetime,
) -> tuple[ParsedPlanOperation, IndicatorRecord]:
    """Resolve an IOC and reject stale or conflicting list state."""
    indicator = session.scalar(
        select(IndicatorRecord).where(
            IndicatorRecord.indicator_type
            == operation.indicator_type,
            IndicatorRecord.normalized_value
            == operation.normalized_value,
        )
    )

    if indicator is None:
        raise PlanApplicationError(
            "Decision plan references an unknown indicator"
        )

    request_link = session.scalar(
        select(RequestIndicator).where(
            RequestIndicator.request_id == plan.request_id,
            RequestIndicator.indicator_id == indicator.id,
        )
    )

    if request_link is None:
        raise PlanApplicationError(
            "Decision plan indicator does not belong to request"
        )

    active_block = session.scalar(
        select(BlocklistEntry).where(
            BlocklistEntry.customer_id == plan.customer_id,
            BlocklistEntry.indicator_id == indicator.id,
            BlocklistEntry.active.is_(True),
        )
    )

    active_exception = session.scalar(
        select(ExceptionEntry).where(
            ExceptionEntry.customer_id == plan.customer_id,
            ExceptionEntry.indicator_id == indicator.id,
            ExceptionEntry.active.is_(True),
        )
    )

    active_exception_is_valid = (
        active_exception is not None
        and as_utc(active_exception.valid_from) <= applied_at
        and (
            active_exception.valid_until is None
            or applied_at < as_utc(active_exception.valid_until)
        )
    )

    if operation.action is PlanOperationAction.ADD_TO_BLOCKLIST:
        if active_block is not None:
            raise PlanApplicationError(
                "Indicator is already in active blocklist"
            )

        if active_exception_is_valid:
            raise PlanApplicationError(
                "Indicator has an active exception"
            )

    if operation.action is PlanOperationAction.ADD_TO_EXCEPTION_LIST:
        if active_exception_is_valid:
            raise PlanApplicationError(
                "Indicator already has an active exception"
            )

        if active_block is not None:
            raise PlanApplicationError(
                "Indicator is present in active blocklist"
            )

        if (
            operation.valid_until is None
            or operation.valid_until <= applied_at
        ):
            raise PlanApplicationError(
                "Exception expiration is not in the future"
            )

    return operation, indicator


def _persist_operation(
    session: Session,
    plan: DecisionPlan,
    operation: ParsedPlanOperation,
    indicator: IndicatorRecord,
    applied_at: datetime,
) -> AppliedOperationDetails:
    """Persist one prevalidated list operation."""
    if operation.action is PlanOperationAction.ADD_TO_BLOCKLIST:
        _close_expired_exception(session, plan, indicator, applied_at)

        entry_id = _new_entry_id("BLK")

        session.add(
            BlocklistEntry(
                id=entry_id,
                customer_id=plan.customer_id,
                indicator_id=indicator.id,
                active=True,
                source_request_id=plan.request_id,
                created_at=applied_at,
            )
        )
    else:
        if (
            operation.customer_statement is None
            or operation.valid_until is None
        ):
            raise PlanApplicationError(
                "Exception operation is incomplete"
            )

        _close_expired_exception(session, plan, indicator, applied_at)

        entry_id = _new_entry_id("EXC")

        session.add(
            ExceptionEntry(
                id=entry_id,
                customer_id=plan.customer_id,
                indicator_id=indicator.id,
                # The exception keeps the customer's quoted words; the
                # analyst console finds their message through the plan.
                reason=operation.customer_statement.text,
                valid_from=applied_at,
                valid_until=operation.valid_until,
                active=True,
                source_request_id=plan.request_id,
                created_at=applied_at,
            )
        )

    return AppliedOperationDetails(
        entry_id=entry_id,
        indicator_id=indicator.id,
        indicator_type=indicator.indicator_type,
        normalized_value=indicator.normalized_value,
        action=operation.action,
    )


def _new_entry_id(prefix: str) -> str:
    """Create a compact technical entry identifier."""
    return f"{prefix}-{uuid4().hex[:16]}"


def _close_expired_exception(
    session: Session,
    plan: DecisionPlan,
    indicator: IndicatorRecord,
    applied_at: datetime,
) -> None:
    """Deactivate the active exception of an indicator before a new entry.

    Validity was checked before any write: an active exception that reaches
    this point is already expired, so it is closed instead of being left
    active next to the new blocklist or exception entry.
    """
    expired_exception = session.scalar(
        select(ExceptionEntry).where(
            ExceptionEntry.customer_id == plan.customer_id,
            ExceptionEntry.indicator_id == indicator.id,
            ExceptionEntry.active.is_(True),
        )
    )

    if expired_exception is not None:
        expired_exception.active = False
        expired_exception.deactivated_at = applied_at
        session.flush()
