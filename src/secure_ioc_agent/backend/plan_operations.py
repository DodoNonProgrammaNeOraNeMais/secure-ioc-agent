"""Parsing of the operations stored in an approved decision plan."""

import json
from dataclasses import dataclass
from datetime import UTC, datetime

from secure_ioc_agent.backend.customer_statement import (
    MAX_STATEMENT_LENGTH,
    CustomerStatement,
    statement_from_operation,
)
from secure_ioc_agent.backend.decision_plan_service import PlanOperationAction
from secure_ioc_agent.backend.decision_plans import DecisionPlan
from secure_ioc_agent.ingestion.indicator import IndicatorType


class PlanApplicationError(ValueError):
    """Raised when an approved plan cannot be safely applied."""


@dataclass(frozen=True, slots=True)
class ParsedPlanOperation:
    """Validated operation parsed from the immutable plan payload."""

    indicator_type: IndicatorType
    normalized_value: str
    action: PlanOperationAction
    customer_statement: CustomerStatement | None
    valid_until: datetime | None


class LegacyPlanFormatError(PlanApplicationError):
    """Raised for a plan created before quoted customer statements.

    Its exceptions carry a motivation written by the model instead of the
    customer's words: such a plan is never applied and must be recreated.
    """


def is_legacy_plan_payload(payload_json: str) -> bool:
    """Return whether a stored payload uses the model-written reason.

    Plans created before quoted customer statements have a ``reason``
    key in their operations. They are shown but never applied.
    """
    try:
        payload = json.loads(payload_json)
    except (ValueError, RecursionError):
        return False

    operations = (
        payload.get("operations") if isinstance(payload, dict) else None
    )

    return isinstance(operations, list) and any(
        isinstance(operation, dict) and "reason" in operation
        for operation in operations
    )


def parse_plan_payload(
    plan: DecisionPlan,
) -> tuple[ParsedPlanOperation, ...]:
    """Parse and validate the stored canonical payload."""
    try:
        payload = json.loads(plan.payload_json)
    except json.JSONDecodeError as exc:
        raise PlanApplicationError(
            "Decision plan payload is not valid JSON"
        ) from exc

    if not isinstance(payload, dict):
        raise PlanApplicationError(
            "Decision plan payload must be an object"
        )

    expected_values = {
        "plan_id": plan.id,
        "request_id": plan.request_id,
        "message_id": plan.message_id,
        "customer_id": plan.customer_id,
        "request_version": plan.request_version,
    }

    for field_name, expected_value in expected_values.items():
        if payload.get(field_name) != expected_value:
            raise PlanApplicationError(
                f"Decision plan payload field does not match: {field_name}"
            )

    raw_operations = payload.get("operations")

    if not isinstance(raw_operations, list) or not raw_operations:
        raise PlanApplicationError(
            "Decision plan payload has no operations"
        )

    return tuple(
        _parse_operation(raw_operation)
        for raw_operation in raw_operations
    )


def _parse_operation(
    raw_operation: object,
) -> ParsedPlanOperation:
    """Parse one strict operation from the plan payload."""
    if not isinstance(raw_operation, dict):
        raise PlanApplicationError(
            "Decision plan operation must be an object"
        )

    try:
        indicator_type = IndicatorType(
            raw_operation["indicator_type"]
        )
        action = PlanOperationAction(
            raw_operation["action"]
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise PlanApplicationError(
            "Decision plan operation has invalid type or action"
        ) from exc

    normalized_value = raw_operation.get(
        "normalized_value"
    )
    raw_valid_until = raw_operation.get("valid_until")

    if (
        not isinstance(normalized_value, str)
        or not normalized_value
    ):
        raise PlanApplicationError(
            "Decision plan operation has invalid IOC value"
        )

    if "reason" in raw_operation:
        raise LegacyPlanFormatError(
            "Decision plan uses the previous format with a model-written "
            "reason; it cannot be applied and must be recreated"
        )

    raw_statement = raw_operation.get("customer_statement")
    customer_statement = statement_from_operation(raw_operation)

    if raw_statement is not None and customer_statement is None:
        raise PlanApplicationError(
            "Decision plan operation has an invalid customer statement"
        )

    valid_until = (
        _parse_iso_datetime(raw_valid_until)
        if raw_valid_until is not None
        else None
    )

    if (
        action is PlanOperationAction.ADD_TO_BLOCKLIST
        and (customer_statement is not None or valid_until is not None)
    ):
        raise PlanApplicationError(
            "Blocklist operation contains exception-only fields"
        )

    if action is PlanOperationAction.ADD_TO_EXCEPTION_LIST:
        if customer_statement is None:
            raise PlanApplicationError(
                "Exception operation requires a customer statement"
            )

        if len(customer_statement.text) > MAX_STATEMENT_LENGTH:
            raise PlanApplicationError(
                "Exception operation customer statement is too long"
            )

        if valid_until is None:
            raise PlanApplicationError(
                "Exception operation requires an expiration"
            )

    return ParsedPlanOperation(
        indicator_type=indicator_type,
        normalized_value=normalized_value,
        action=action,
        customer_statement=customer_statement,
        valid_until=valid_until,
    )


def _parse_iso_datetime(raw_value: object) -> datetime:
    """Parse an aware ISO timestamp and normalize it to UTC."""
    if not isinstance(raw_value, str):
        raise PlanApplicationError(
            "Plan datetime must be an ISO string"
        )

    try:
        parsed_value = datetime.fromisoformat(raw_value)
    except ValueError as exc:
        raise PlanApplicationError(
            "Plan datetime is not valid ISO format"
        ) from exc

    if parsed_value.tzinfo is None:
        raise PlanApplicationError(
            "Plan datetime must include timezone information"
        )

    return parsed_value.astimezone(UTC)
