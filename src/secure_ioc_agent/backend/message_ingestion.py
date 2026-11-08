"""Safe registration of received plain-text customer messages."""

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256

from sqlalchemy import select
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.email_address import (
    EmailAddressValidationError,
    normalize_email_address,
)
from secure_ioc_agent.backend.models import (
    MessageProcessingStatus,
    ReceivedMessage,
    ValidationRequest,
)

MAX_MESSAGE_BYTES = 262_144
MAX_SUBJECT_CHARACTERS = 500


class MessageIngestionError(ValueError):
    """Raised when a received message cannot be safely registered."""


class DuplicateMessageError(MessageIngestionError):
    """Raised when the same source message was already registered."""


@dataclass(frozen=True, slots=True)
class RegisteredMessageDetails:
    """Immutable result of successful message registration."""

    message_id: str
    request_id: str | None
    sender: str
    subject: str
    source_hash: str
    received_at: datetime
    processing_status: MessageProcessingStatus


def register_received_message(
    session: Session,
    message_id: object,
    request_id: object,
    sender: object,
    subject: object,
    body_text: object,
    received_at: object,
) -> RegisteredMessageDetails:
    """Validate and register a plain-text message without executing content."""
    validated_message_id = _require_text(
        message_id,
        field_name="Message ID",
    )
    validated_request_id = _optional_request_id(
        session,
        request_id,
    )

    try:
        normalized_sender = normalize_email_address(sender)
    except EmailAddressValidationError as exc:
        raise MessageIngestionError(
            "Sender email address is invalid"
        ) from exc

    validated_subject = _require_text(
        subject,
        field_name="Subject",
    )
    validated_body = _require_text(
        body_text,
        field_name="Message body",
    )

    if len(validated_subject) > MAX_SUBJECT_CHARACTERS:
        raise MessageIngestionError(
            "Subject exceeds 500 characters"
        )

    normalized_received_at = _normalize_received_at(received_at)

    payload_size = len(
        (
            normalized_sender
            + "\n"
            + validated_subject
            + "\n"
            + validated_body
        ).encode("utf-8")
    )

    if payload_size > MAX_MESSAGE_BYTES:
        raise MessageIngestionError(
            "Message exceeds the 262144-byte limit"
        )

    source_hash = _calculate_source_hash(
        sender=normalized_sender,
        subject=validated_subject,
        body_text=validated_body,
    )

    existing_message_id = session.scalar(
        select(ReceivedMessage.id).where(
            ReceivedMessage.source_hash == source_hash
        )
    )

    if existing_message_id is not None:
        raise DuplicateMessageError(
            f"Message already registered as {existing_message_id}"
        )

    message = ReceivedMessage(
        id=validated_message_id,
        request_id=validated_request_id,
        sender=normalized_sender,
        subject=validated_subject,
        body_text=validated_body,
        source_hash=source_hash,
        received_at=normalized_received_at,
        processing_status=MessageProcessingStatus.RECEIVED,
    )

    session.add(message)
    session.flush()

    return RegisteredMessageDetails(
        message_id=message.id,
        request_id=message.request_id,
        sender=message.sender,
        subject=message.subject,
        source_hash=message.source_hash,
        received_at=normalized_received_at,
        processing_status=message.processing_status,
    )


def _require_text(
    raw_value: object,
    field_name: str,
) -> str:
    """Return non-blank text or raise a controlled error."""
    if not isinstance(raw_value, str):
        raise MessageIngestionError(
            f"{field_name} must be a string"
        )

    value = raw_value.strip()

    if not value:
        raise MessageIngestionError(
            f"{field_name} cannot be blank"
        )

    return value


def _optional_request_id(
    session: Session,
    raw_request_id: object,
) -> str | None:
    """Validate an optional request reference."""
    if raw_request_id is None:
        return None

    request_id = _require_text(
        raw_request_id,
        field_name="Request ID",
    )

    request_exists = session.scalar(
        select(ValidationRequest.id).where(
            ValidationRequest.id == request_id
        )
    )

    if request_exists is None:
        raise MessageIngestionError(
            f"Validation request does not exist: {request_id}"
        )

    return request_id


def _normalize_received_at(raw_value: object) -> datetime:
    """Return an aware UTC timestamp."""
    if not isinstance(raw_value, datetime):
        raise MessageIngestionError(
            "Received timestamp must be a datetime"
        )

    if raw_value.tzinfo is None:
        raise MessageIngestionError(
            "Received timestamp must include timezone information"
        )

    return raw_value.astimezone(UTC)


def _calculate_source_hash(
    sender: str,
    subject: str,
    body_text: str,
) -> str:
    """Calculate a stable hash for duplicate detection."""
    canonical_payload = json.dumps(
        {
            "sender": sender,
            "subject": subject,
            "body_text": body_text,
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    return sha256(canonical_payload).hexdigest()