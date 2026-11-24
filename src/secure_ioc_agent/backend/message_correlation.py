"""Deterministic correlation of received and originally requested IOCs."""

from dataclasses import dataclass

from sqlalchemy.orm import Session

from secure_ioc_agent.backend.customer_intent import (
    CustomerIntent,
    classify_customer_intent,
    contains_suspicious_marker,
)
from secure_ioc_agent.backend.models import ReceivedMessage
from secure_ioc_agent.backend.repositories import get_validation_request
from secure_ioc_agent.ingestion.defang import refang
from secure_ioc_agent.ingestion.indicator import Indicator
from secure_ioc_agent.ingestion.indicator_extractor import extract_indicators


class MessageCorrelationError(ValueError):
    """Raised when a message cannot be correlated to a request."""


@dataclass(frozen=True, slots=True)
class MessageCorrelationResult:
    """Immutable result of deterministic IOC correlation."""

    message_id: str
    request_id: str
    extracted_indicators: tuple[Indicator, ...]
    matched_indicators: tuple[Indicator, ...]
    missing_indicators: tuple[Indicator, ...]
    unexpected_indicators: tuple[Indicator, ...]
    customer_intents: tuple[tuple[Indicator, CustomerIntent], ...]
    message_suspicious: bool


def correlate_message_indicators(
    session: Session,
    message_id: object,
) -> MessageCorrelationResult:
    """Compare message IOCs with those in the original request."""
    validated_message_id = _validate_message_id(message_id)

    message = session.get(
        ReceivedMessage,
        validated_message_id,
    )

    if message is None:
        raise MessageCorrelationError(
            f"Received message does not exist: {validated_message_id}"
        )

    if message.request_id is None:
        raise MessageCorrelationError(
            "Received message is not associated with a validation request"
        )

    request_details = get_validation_request(
        session,
        message.request_id,
    )

    if request_details is None:
        raise MessageCorrelationError(
            f"Validation request does not exist: {message.request_id}"
        )

    # Defanged forms such as 203[.]0[.]113[.]18 count as citations, as in
    # the eligibility check and in the intent classification: otherwise an
    # indicator the customer did answer would be reported as missing.
    extracted_indicators = tuple(
        extract_indicators(refang(message.body_text))
    )
    expected_indicators = tuple(
        item.to_indicator()
        for item in request_details.indicators
    )

    extracted_set = set(extracted_indicators)
    expected_set = set(expected_indicators)

    matched_indicators = tuple(
        indicator
        for indicator in extracted_indicators
        if indicator in expected_set
    )
    unexpected_indicators = tuple(
        indicator
        for indicator in extracted_indicators
        if indicator not in expected_set
    )
    missing_indicators = tuple(
        indicator
        for indicator in expected_indicators
        if indicator not in extracted_set
    )

    # Every indicator of the request and of the message gets a label.
    classified = tuple(
        dict.fromkeys(expected_indicators + extracted_indicators)
    )

    return MessageCorrelationResult(
        message_id=message.id,
        request_id=message.request_id,
        extracted_indicators=extracted_indicators,
        matched_indicators=matched_indicators,
        missing_indicators=missing_indicators,
        unexpected_indicators=unexpected_indicators,
        customer_intents=tuple(
            (indicator, classify_customer_intent(message.body_text, indicator))
            for indicator in classified
        ),
        message_suspicious=contains_suspicious_marker(message.body_text),
    )


def _validate_message_id(raw_value: object) -> str:
    """Return a non-blank message ID."""
    if not isinstance(raw_value, str):
        raise MessageCorrelationError(
            "Message ID must be a string"
        )

    value = raw_value.strip()

    if not value:
        raise MessageCorrelationError(
            "Message ID cannot be blank"
        )

    return value