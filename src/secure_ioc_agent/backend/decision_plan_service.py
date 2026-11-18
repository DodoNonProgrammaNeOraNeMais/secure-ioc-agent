"""Creation and integrity verification of immutable decision plans."""

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from hashlib import sha256

from sqlalchemy.orm import Session

from secure_ioc_agent.backend.customer_intent import (
    assess_customer_intent,
    exception_refusal,
)
from secure_ioc_agent.backend.customer_statement import (
    CustomerStatement,
    extract_customer_statement,
)
from secure_ioc_agent.backend.decision_plans import (
    DecisionPlan,
    DecisionPlanStatus,
)
from secure_ioc_agent.backend.decision_validation import (
    CustomerDecisionAction,
    DecisionValidationResult,
    DecisionValidationStatus,
)
from secure_ioc_agent.backend.identifiers import next_sequential_identifier
from secure_ioc_agent.backend.models import (
    ReceivedMessage,
    ValidationRequest,
)
from secure_ioc_agent.ingestion.indicator import Indicator

DEFAULT_EXCEPTION_DURATION_DAYS = 30
PLAN_ID_PREFIX = "PLAN"
# Blocking decisions described one by one in a refusal; the others are
# only counted, so the error stays short even with 128 decisions.
MAX_REPORTED_BLOCKING_ERRORS = 5


class PlanOperationAction(StrEnum):
    """Supported list modifications contained in a decision plan."""

    ADD_TO_BLOCKLIST = "ADD_TO_BLOCKLIST"
    ADD_TO_EXCEPTION_LIST = "ADD_TO_EXCEPTION_LIST"


class DecisionPlanError(ValueError):
    """Raised when a safe decision plan cannot be created."""


class DecisionPlanIdConflictError(DecisionPlanError):
    """Raised when the plan ID is already used by another plan."""


@dataclass(frozen=True, slots=True)
class DecisionPlanOperation:
    """Immutable operation stored inside a decision plan.

    An exception carries the customer's own words quoted by the server
    from the stored message; a blocklist operation carries none.
    """

    indicator_type: str
    normalized_value: str
    action: PlanOperationAction
    customer_statement: CustomerStatement | None
    valid_until: datetime | None


@dataclass(frozen=True, slots=True)
class DecisionPlanDetails:
    """Immutable result of decision-plan creation."""

    plan_id: str
    request_id: str
    message_id: str
    customer_id: str
    request_version: int
    status: DecisionPlanStatus
    operations: tuple[DecisionPlanOperation, ...]
    payload_json: str
    payload_hash: str
    created_at: datetime


def create_decision_plan(
    session: Session,
    plan_id: object,
    message_id: object,
    validation_result: object,
    created_at: object,
    exception_duration_days: int = DEFAULT_EXCEPTION_DURATION_DAYS,
) -> DecisionPlanDetails:
    """Create an immutable plan from deterministically validated decisions."""
    validated_plan_id = _require_text(
        plan_id,
        field_name="Plan ID",
    )
    validated_message_id = _require_text(
        message_id,
        field_name="Message ID",
    )
    validated_created_at = _require_aware_datetime(created_at)

    if not isinstance(
        validation_result,
        DecisionValidationResult,
    ):
        raise TypeError(
            "Validation result must be a DecisionValidationResult"
        )

    if validation_result.has_blocking_errors:
        raise DecisionPlanError(
            _blocking_errors_message(
                session,
                validated_message_id,
                validation_result,
            )
        )

    if (
        not isinstance(exception_duration_days, int)
        or isinstance(exception_duration_days, bool)
    ):
        raise TypeError(
            "Exception duration must be an integer"
        )

    if exception_duration_days <= 0:
        raise DecisionPlanError(
            "Exception duration must be positive"
        )

    validation_request = session.get(
        ValidationRequest,
        validation_result.request_id,
    )

    if validation_request is None:
        raise DecisionPlanError(
            "Validation request no longer exists"
        )

    if (
        validation_request.customer_id
        != validation_result.customer_id
    ):
        raise DecisionPlanError(
            "Validation result customer does not match request"
        )

    message = session.get(
        ReceivedMessage,
        validated_message_id,
    )

    if message is None:
        raise DecisionPlanError(
            f"Received message does not exist: {validated_message_id}"
        )

    if message.request_id != validation_result.request_id:
        raise DecisionPlanError(
            "Received message does not belong to validation request"
        )

    if session.get(DecisionPlan, validated_plan_id) is not None:
        raise DecisionPlanIdConflictError(
            f"Decision plan already exists: {validated_plan_id}"
        )

    operations = _build_operations(
        validation_result=validation_result,
        message=message,
        created_at=validated_created_at,
        exception_duration_days=exception_duration_days,
    )

    if not operations:
        raise DecisionPlanError(
            "Decision plan contains no effective operations"
        )

    payload = {
        "plan_id": validated_plan_id,
        "request_id": validation_result.request_id,
        "message_id": validated_message_id,
        "customer_id": validation_result.customer_id,
        "request_version": validation_request.version,
        "created_at": validated_created_at.isoformat(),
        "operations": [
            _operation_to_payload(operation)
            for operation in operations
        ],
    }

    payload_json = _canonical_json(payload)
    payload_hash = sha256(
        payload_json.encode("utf-8")
    ).hexdigest()

    plan = DecisionPlan(
        id=validated_plan_id,
        request_id=validation_result.request_id,
        message_id=validated_message_id,
        customer_id=validation_result.customer_id,
        request_version=validation_request.version,
        operation_count=len(operations),
        payload_json=payload_json,
        payload_hash=payload_hash,
        status=DecisionPlanStatus.AWAITING_APPROVAL,
        created_at=validated_created_at,
    )

    session.add(plan)
    session.flush()

    return DecisionPlanDetails(
        plan_id=plan.id,
        request_id=plan.request_id,
        message_id=plan.message_id,
        customer_id=plan.customer_id,
        request_version=plan.request_version,
        status=plan.status,
        operations=operations,
        payload_json=plan.payload_json,
        payload_hash=plan.payload_hash,
        created_at=validated_created_at,
    )


def next_decision_plan_id(session: Session) -> str:
    """Return the next free PLAN-NNNN identifier.

    The value is read in the caller's transaction. Two concurrent
    creators may compute the same value: the second insert is refused
    and the caller retries with a new identifier.
    """
    return next_sequential_identifier(
        session,
        DecisionPlan.id,
        PLAN_ID_PREFIX,
    )


def verify_decision_plan_integrity(
    plan: DecisionPlan,
) -> bool:
    """Return whether the stored payload still matches its hash."""
    calculated_hash = sha256(
        plan.payload_json.encode("utf-8")
    ).hexdigest()

    return calculated_hash == plan.payload_hash


def _build_operations(
    validation_result: DecisionValidationResult,
    message: ReceivedMessage,
    created_at: datetime,
    exception_duration_days: int,
) -> tuple[DecisionPlanOperation, ...]:
    """Build only effective operations from validated decisions."""
    operations: list[DecisionPlanOperation] = []

    for decision in validation_result.decisions:
        if (
            decision.status
            is not DecisionValidationStatus.VALID
        ):
            continue

        normalized_value = _validated_indicator_value(
            decision.indicator
        )

        if (
            decision.action
            is CustomerDecisionAction.BLOCK
        ):
            operations.append(
                DecisionPlanOperation(
                    indicator_type=(
                        decision.indicator.indicator_type.value
                    ),
                    normalized_value=normalized_value,
                    action=(
                        PlanOperationAction.ADD_TO_BLOCKLIST
                    ),
                    customer_statement=None,
                    valid_until=None,
                )
            )
            continue

        if (
            decision.action
            is CustomerDecisionAction.EXCEPTION
        ):
            operations.append(
                DecisionPlanOperation(
                    indicator_type=(
                        decision.indicator.indicator_type.value
                    ),
                    normalized_value=normalized_value,
                    action=(
                        PlanOperationAction.ADD_TO_EXCEPTION_LIST
                    ),
                    customer_statement=_quote_customer(
                        message,
                        decision.indicator,
                    ),
                    valid_until=(
                        created_at
                        + timedelta(
                            days=exception_duration_days
                        )
                    ),
                )
            )

    return tuple(operations)


def _blocking_errors_message(
    session: Session,
    message_id: str,
    validation_result: DecisionValidationResult,
) -> str:
    """Say which decisions block the plan, and why for exceptions."""
    message = session.get(ReceivedMessage, message_id)
    details: list[str] = []

    for decision in validation_result.decisions:
        if not decision.blocking:
            continue

        detail = decision.status.value

        if (
            decision.status
            is DecisionValidationStatus.EXCEPTION_NOT_REQUESTED
            and message is not None
        ):
            detail = (
                exception_refusal(
                    decision.indicator,
                    assess_customer_intent(
                        message.body_text,
                        decision.indicator,
                    ),
                )
                or detail
            )

        details.append(
            f"{decision.indicator.indicator_type.value} "
            f"{decision.indicator.value}: {detail}"
        )

    shown = details[:MAX_REPORTED_BLOCKING_ERRORS]
    hidden = len(details) - len(shown)
    text = "Decision validation contains blocking errors: " + "; ".join(
        shown
    )

    if hidden:
        text += f"; and {hidden} more"

    return text


def _quote_customer(
    message: ReceivedMessage,
    indicator: Indicator,
) -> CustomerStatement:
    """Quote the stored message about one excepted indicator.

    The exception is refused unless the customer explicitly asked for it
    and the message contains no instructions for an automated system:
    this check does not rely on the validation result passed in.
    """
    text = extract_customer_statement(message.body_text, indicator)

    if text is None:
        raise DecisionPlanError(
            "Decision refers to an indicator not cited in the received "
            f"message: {indicator.indicator_type.value} {indicator.value}"
        )

    refusal = exception_refusal(
        indicator,
        assess_customer_intent(message.body_text, indicator),
    )

    if refusal is not None:
        raise DecisionPlanError(refusal)

    return CustomerStatement(message_id=message.id, text=text)


def _validated_indicator_value(
    indicator: Indicator,
) -> str:
    """Return the validated string value stored in an indicator."""
    if not isinstance(indicator.value, str):
        raise DecisionPlanError(
            "Validated indicator value must be a string"
        )

    return indicator.value


def _operation_to_payload(
    operation: DecisionPlanOperation,
) -> dict[str, object]:
    """Convert one operation to its canonical JSON representation."""
    return {
        "indicator_type": operation.indicator_type,
        "normalized_value": operation.normalized_value,
        "action": operation.action.value,
        "customer_statement": (
            operation.customer_statement.to_payload()
            if operation.customer_statement is not None
            else None
        ),
        "valid_until": (
            operation.valid_until.isoformat()
            if operation.valid_until is not None
            else None
        ),
    }


def _canonical_json(payload: dict[str, object]) -> str:
    """Serialize a payload using stable JSON formatting."""
    return json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def _require_text(
    raw_value: object,
    field_name: str,
) -> str:
    """Return non-blank text."""
    if not isinstance(raw_value, str):
        raise TypeError(
            f"{field_name} must be a string"
        )

    value = raw_value.strip()

    if not value:
        raise DecisionPlanError(
            f"{field_name} cannot be blank"
        )

    return value


def _require_aware_datetime(
    raw_value: object,
) -> datetime:
    """Return an aware UTC datetime."""
    if not isinstance(raw_value, datetime):
        raise TypeError(
            "Plan creation timestamp must be a datetime"
        )

    if raw_value.tzinfo is None:
        raise DecisionPlanError(
            "Plan creation timestamp must include timezone information"
        )

    return raw_value.astimezone(UTC)
