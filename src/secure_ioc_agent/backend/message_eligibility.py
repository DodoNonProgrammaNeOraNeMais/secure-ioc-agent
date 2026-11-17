"""Deterministic checks that a received message can originate a decision plan."""

from collections.abc import Iterable

from sqlalchemy.orm import Session

from secure_ioc_agent.backend.models import (
    MessageProcessingStatus,
    ReceivedMessage,
    ValidationRequest,
)
from secure_ioc_agent.backend.request_lifecycle import OPEN_REQUEST_STATUSES
from secure_ioc_agent.backend.sender_validation import (
    validate_stored_message_sender,
)
from secure_ioc_agent.ingestion.defang import refang
from secure_ioc_agent.ingestion.indicator import Indicator
from secure_ioc_agent.ingestion.indicator_extractor import extract_indicators


class MessageEligibilityError(ValueError):
    """Raised when a received message cannot originate a decision plan."""


def require_message_eligible_for_plan(
    session: Session,
    message_id: str,
    request_id: str,
    indicators: Iterable[Indicator],
) -> None:
    """Reject plans based on unusable, untrusted or unrelated messages.

    The request must still be open (sent and not closed), the message
    must belong to it, must not have been processed already, must come from a contact authorized for the customer at the
    recorded reception time and must cite every indicator in the decisions.
    Sender and reception time are always read from the database.
    """
    validation = validate_stored_message_sender(
        session=session,
        message_id=message_id,
    )

    if validation.request_id != request_id:
        raise MessageEligibilityError(
            "Received message does not belong to validation request"
        )

    require_request_open(session, request_id)

    message = session.get(
        ReceivedMessage,
        message_id,
    )

    if message is None:
        raise MessageEligibilityError(
            f"Received message does not exist: {message_id}"
        )

    if message.processing_status != MessageProcessingStatus.RECEIVED:
        raise MessageEligibilityError(
            "Received message has already been processed: "
            f"{message.processing_status}"
        )

    if not validation.result.valid_at_message_time:
        raise MessageEligibilityError(
            "Message sender is not an authorized customer contact "
            "at the recorded reception time"
        )

    cited_indicators = indicators_cited_in(message.body_text)

    for indicator in indicators:
        if indicator not in cited_indicators:
            raise MessageEligibilityError(
                "Decision refers to an indicator not cited in the "
                f"received message: {indicator.indicator_type.value} "
                f"{indicator.value}"
            )


def require_request_open(session: Session, request_id: str) -> None:
    """Refuse decisions on a request that is not waiting for an answer.

    Only SENT and AWAITING_RESPONSE requests accept decisions: a CLOSED
    request has no allowed transition left, a CREATED one was never sent
    to the customer.
    """
    validation_request = session.get(ValidationRequest, request_id)

    if validation_request is None:
        raise MessageEligibilityError(
            f"Validation request does not exist: {request_id}"
        )

    if validation_request.status not in OPEN_REQUEST_STATUSES:
        raise MessageEligibilityError(
            "Validation request is not open for decisions: "
            f"{validation_request.status.value}"
        )


def indicators_cited_in(body_text: str) -> set[Indicator]:
    """Return the indicators cited in a message, defanged forms included."""
    return set(extract_indicators(refang(body_text)))
