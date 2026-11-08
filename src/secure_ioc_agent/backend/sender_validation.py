"""Application-level validation of customer email senders."""

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.email_address import (
    EmailAddressValidationError,
    normalize_email_address,
)
from secure_ioc_agent.backend.models import (
    CustomerContact,
    ValidationRequest,
)


@dataclass(frozen=True, slots=True)
class SenderValidationResult:
    """Immutable result of sender validation."""

    request_found: bool
    normalized_sender: str | None
    customer_match: bool
    authorized_contact: bool
    valid_at_message_time: bool
    authentication_verified: bool
    contact_id: str | None


def validate_message_sender(
    session: Session,
    request_id: str,
    sender: object,
    received_at: datetime,
) -> SenderValidationResult:
    """Validate sender coherence without claiming email authentication."""
    validation_request = session.get(
        ValidationRequest,
        request_id,
    )

    if validation_request is None:
        return _empty_result(request_found=False)

    try:
        normalized_sender = normalize_email_address(sender)
    except EmailAddressValidationError:
        return _empty_result(request_found=True)

    message_time = _as_utc(received_at)

    contacts = session.scalars(
        select(CustomerContact)
        .where(
            CustomerContact.normalized_email
            == normalized_sender
        )
        .order_by(CustomerContact.id)
    ).all()

    matching_contact = next(
        (
            contact
            for contact in contacts
            if contact.customer_id
            == validation_request.customer_id
        ),
        None,
    )

    selected_contact = (
        matching_contact
        if matching_contact is not None
        else contacts[0] if contacts else None
    )

    if selected_contact is None:
        return SenderValidationResult(
            request_found=True,
            normalized_sender=normalized_sender,
            customer_match=False,
            authorized_contact=False,
            valid_at_message_time=False,
            authentication_verified=False,
            contact_id=None,
        )

    customer_match = (
        selected_contact.customer_id
        == validation_request.customer_id
    )
    authorized_contact = selected_contact.is_authorized

    valid_from = _as_utc(selected_contact.valid_from)
    valid_until = (
        _as_utc(selected_contact.valid_until)
        if selected_contact.valid_until is not None
        else None
    )

    valid_at_message_time = (
        customer_match
        and authorized_contact
        and message_time >= valid_from
        and (
            valid_until is None
            or message_time < valid_until
        )
    )

    return SenderValidationResult(
        request_found=True,
        normalized_sender=normalized_sender,
        customer_match=customer_match,
        authorized_contact=authorized_contact,
        valid_at_message_time=valid_at_message_time,
        authentication_verified=False,
        contact_id=selected_contact.id,
    )


def _empty_result(
    request_found: bool,
) -> SenderValidationResult:
    """Return a validation result with no accepted sender."""
    return SenderValidationResult(
        request_found=request_found,
        normalized_sender=None,
        customer_match=False,
        authorized_contact=False,
        valid_at_message_time=False,
        authentication_verified=False,
        contact_id=None,
    )


def _as_utc(value: datetime) -> datetime:
    """Return an aware UTC datetime."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)

    return value.astimezone(UTC)