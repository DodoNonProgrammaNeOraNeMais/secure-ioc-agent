"""Deterministic checks that a received message can originate a decision plan."""

from collections.abc import Iterable

from sqlalchemy.orm import Session

from secure_ioc_agent.backend.models import (
    MessageProcessingStatus,
    ReceivedMessage,
)
from secure_ioc_agent.backend.sender_validation import (
    validate_stored_message_sender,
)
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

    The message must belong to the request, must not have been processed
    already, must come from a contact authorized for the customer at the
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


def indicators_cited_in(body_text: str) -> set[Indicator]:
    """Return the indicators cited in a message, defanged forms included."""
    return set(extract_indicators(_refang(body_text)))


_DEFANGED_DOTS = ("[.]", "(.)", "{.}", "[dot]", "(dot)")


def _refang(text: str) -> str:
    """Restore dots in indicators written in the common defanged form.

    Analysts and customers often write 203[.]0[.]113[.]18 so that an
    address cannot be clicked; the citation check must still recognize it.
    """
    for defanged_dot in _DEFANGED_DOTS:
        text = text.replace(defanged_dot, ".")

    return text
