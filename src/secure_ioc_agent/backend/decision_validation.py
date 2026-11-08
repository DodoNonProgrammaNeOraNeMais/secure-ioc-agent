"""Deterministic validation of structured customer IOC decisions."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from sqlalchemy.orm import Session

from secure_ioc_agent.backend.repositories import get_validation_request
from secure_ioc_agent.backend.security_list_repository import (
    get_customer_security_lists,
)
from secure_ioc_agent.ingestion.indicator import Indicator


class CustomerDecisionAction(StrEnum):
    """Actions explicitly communicated by a customer."""

    BLOCK = "BLOCK"
    EXCEPTION = "EXCEPTION"
    PENDING = "PENDING"


class DecisionValidationStatus(StrEnum):
    """Deterministic validation result for one customer decision."""

    VALID = "VALID"
    PENDING = "PENDING"
    UNEXPECTED_INDICATOR = "UNEXPECTED_INDICATOR"
    DUPLICATE_DECISION = "DUPLICATE_DECISION"
    CONFLICTING_DECISION = "CONFLICTING_DECISION"
    ALREADY_BLOCKED = "ALREADY_BLOCKED"
    ALREADY_EXCEPTED = "ALREADY_EXCEPTED"
    BLOCK_CONFLICTS_WITH_EXCEPTION = (
        "BLOCK_CONFLICTS_WITH_EXCEPTION"
    )
    EXCEPTION_CONFLICTS_WITH_BLOCKLIST = (
        "EXCEPTION_CONFLICTS_WITH_BLOCKLIST"
    )
    MISSING_EXCEPTION_REASON = "MISSING_EXCEPTION_REASON"


class DecisionValidationError(ValueError):
    """Raised when a decision set cannot be validated."""


@dataclass(frozen=True, slots=True)
class CustomerIndicatorDecision:
    """Structured customer decision received from an external interpreter."""

    indicator: Indicator
    action: CustomerDecisionAction
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class ValidatedIndicatorDecision:
    """Immutable validation result for one indicator decision."""

    indicator: Indicator
    action: CustomerDecisionAction
    status: DecisionValidationStatus
    reason: str | None
    blocking: bool


@dataclass(frozen=True, slots=True)
class DecisionValidationResult:
    """Immutable validation result for one validation request."""

    request_id: str
    customer_id: str
    decisions: tuple[ValidatedIndicatorDecision, ...]
    has_blocking_errors: bool


def validate_indicator_decisions(
    session: Session,
    request_id: object,
    decisions: object,
    at_time: datetime,
) -> DecisionValidationResult:
    """Validate structured decisions against request and customer lists."""
    validated_request_id = _validate_request_id(request_id)
    validated_decisions = _validate_decision_collection(decisions)

    request_details = get_validation_request(
        session,
        validated_request_id,
    )

    if request_details is None:
        raise DecisionValidationError(
            f"Validation request does not exist: {validated_request_id}"
        )

    security_lists = get_customer_security_lists(
        session=session,
        customer_id=request_details.customer_id,
        at_time=at_time,
    )

    expected_indicators = {
        item.to_indicator()
        for item in request_details.indicators
    }
    blocked_indicators = {
        item.to_indicator()
        for item in security_lists.blocklist_entries
    }
    excepted_indicators = {
        item.to_indicator()
        for item in security_lists.exception_entries
    }

    duplicate_indicators, conflicting_indicators = (
        _find_repeated_decisions(validated_decisions)
    )

    results = tuple(
        _validate_single_decision(
            decision=decision,
            expected_indicators=expected_indicators,
            blocked_indicators=blocked_indicators,
            excepted_indicators=excepted_indicators,
            duplicate_indicators=duplicate_indicators,
            conflicting_indicators=conflicting_indicators,
        )
        for decision in validated_decisions
    )

    return DecisionValidationResult(
        request_id=request_details.request_id,
        customer_id=request_details.customer_id,
        decisions=results,
        has_blocking_errors=any(
            result.blocking
            for result in results
        ),
    )


def _validate_single_decision(
    decision: CustomerIndicatorDecision,
    expected_indicators: set[Indicator],
    blocked_indicators: set[Indicator],
    excepted_indicators: set[Indicator],
    duplicate_indicators: set[Indicator],
    conflicting_indicators: set[Indicator],
) -> ValidatedIndicatorDecision:
    """Validate one decision using deterministic business rules."""
    indicator = decision.indicator
    normalized_reason = _normalize_optional_reason(
        decision.reason
    )

    if indicator in conflicting_indicators:
        return _result(
            decision,
            DecisionValidationStatus.CONFLICTING_DECISION,
            normalized_reason,
            blocking=True,
        )

    if indicator in duplicate_indicators:
        return _result(
            decision,
            DecisionValidationStatus.DUPLICATE_DECISION,
            normalized_reason,
            blocking=True,
        )

    if indicator not in expected_indicators:
        return _result(
            decision,
            DecisionValidationStatus.UNEXPECTED_INDICATOR,
            normalized_reason,
            blocking=True,
        )

    if decision.action is CustomerDecisionAction.PENDING:
        return _result(
            decision,
            DecisionValidationStatus.PENDING,
            normalized_reason,
            blocking=False,
        )

    if (
        decision.action is CustomerDecisionAction.EXCEPTION
        and normalized_reason is None
    ):
        return _result(
            decision,
            DecisionValidationStatus.MISSING_EXCEPTION_REASON,
            normalized_reason,
            blocking=True,
        )

    if decision.action is CustomerDecisionAction.BLOCK:
        if indicator in excepted_indicators:
            return _result(
                decision,
                DecisionValidationStatus.BLOCK_CONFLICTS_WITH_EXCEPTION,
                normalized_reason,
                blocking=True,
            )

        if indicator in blocked_indicators:
            return _result(
                decision,
                DecisionValidationStatus.ALREADY_BLOCKED,
                normalized_reason,
                blocking=False,
            )

    if decision.action is CustomerDecisionAction.EXCEPTION:
        if indicator in blocked_indicators:
            return _result(
                decision,
                DecisionValidationStatus.EXCEPTION_CONFLICTS_WITH_BLOCKLIST,
                normalized_reason,
                blocking=True,
            )

        if indicator in excepted_indicators:
            return _result(
                decision,
                DecisionValidationStatus.ALREADY_EXCEPTED,
                normalized_reason,
                blocking=False,
            )

    return _result(
        decision,
        DecisionValidationStatus.VALID,
        normalized_reason,
        blocking=False,
    )


def _find_repeated_decisions(
    decisions: tuple[CustomerIndicatorDecision, ...],
) -> tuple[set[Indicator], set[Indicator]]:
    """Return duplicate and conflicting indicators."""
    actions_by_indicator: dict[
        Indicator,
        list[CustomerDecisionAction],
    ] = {}

    for decision in decisions:
        actions_by_indicator.setdefault(
            decision.indicator,
            [],
        ).append(decision.action)

    duplicate_indicators: set[Indicator] = set()
    conflicting_indicators: set[Indicator] = set()

    for indicator, actions in actions_by_indicator.items():
        if len(actions) < 2:
            continue

        if len(set(actions)) == 1:
            duplicate_indicators.add(indicator)
        else:
            conflicting_indicators.add(indicator)

    return duplicate_indicators, conflicting_indicators


def _validate_request_id(raw_value: object) -> str:
    """Return a non-blank request ID."""
    if not isinstance(raw_value, str):
        raise TypeError("Request ID must be a string")

    value = raw_value.strip()

    if not value:
        raise DecisionValidationError(
            "Request ID cannot be blank"
        )

    return value


def _validate_decision_collection(
    raw_value: object,
) -> tuple[CustomerIndicatorDecision, ...]:
    """Return a non-empty tuple of typed customer decisions."""
    if not isinstance(raw_value, (list, tuple)):
        raise TypeError(
            "Decisions must be provided as a list or tuple"
        )

    if not raw_value:
        raise DecisionValidationError(
            "At least one customer decision is required"
        )

    if not all(
        isinstance(item, CustomerIndicatorDecision)
        for item in raw_value
    ):
        raise DecisionValidationError(
            "Every decision must be a CustomerIndicatorDecision"
        )

    return tuple(raw_value)


def _normalize_optional_reason(
    raw_value: str | None,
) -> str | None:
    """Normalize an optional decision reason."""
    if raw_value is None:
        return None

    normalized_value = raw_value.strip()

    if not normalized_value:
        return None

    return normalized_value


def _result(
    decision: CustomerIndicatorDecision,
    status: DecisionValidationStatus,
    reason: str | None,
    blocking: bool,
) -> ValidatedIndicatorDecision:
    """Create one immutable validation result."""
    return ValidatedIndicatorDecision(
        indicator=decision.indicator,
        action=decision.action,
        status=status,
        reason=reason,
        blocking=blocking,
    )