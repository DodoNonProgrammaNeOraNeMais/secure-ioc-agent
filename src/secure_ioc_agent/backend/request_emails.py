"""The email sent to the customer for a validation request.

The text is built by the sender (the demonstration simulator writes the
same text to its .eml file); this module stores it, with who signed it,
in the transaction that marks the request SENT, and reads it back for
the analyst console.
"""

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import inspect
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.account_service import stored_display_name
from secure_ioc_agent.backend.models import RequestEmail
from secure_ioc_agent.backend.operator_accounts import (
    ROLE_TITLES,
    AccountRole,
)

REQUEST_EMAIL_TABLE = RequestEmail.__tablename__


class RequestEmailError(ValueError):
    """Raised when the email of a request cannot be stored."""


@dataclass(frozen=True, slots=True)
class EmailSigner:
    """The person whose name closes the email: name and title."""

    name: str
    title: str


@dataclass(frozen=True, slots=True)
class StoredRequestEmail:
    """The registered email of one request, as shown to the analyst."""

    request_id: str
    sender: str
    recipient: str
    subject: str
    body_text: str
    sent_at: datetime
    sent_by: str
    signer_name: str
    signer_title: str


def signer_for_account(
    user_id: str,
    display_name: str | None,
    role: AccountRole,
) -> EmailSigner:
    """Return the signature of an account; without a valid name, its ID.

    The name comes from auth.db: it is validated again here, so a value
    written there by hand never reaches the body of an email.
    """
    return EmailSigner(
        name=stored_display_name(display_name) or user_id,
        title=ROLE_TITLES[role],
    )


def record_request_email(
    session: Session,
    request_id: str,
    sender: str,
    recipient: str,
    subject: str,
    body_text: str,
    sent_at: datetime,
    sent_by: str,
    signer: EmailSigner,
) -> None:
    """Add the email of a request to the caller's transaction."""
    if sent_at.tzinfo is None:
        raise RequestEmailError("Sent time must be timezone-aware")

    if session.get(RequestEmail, request_id) is not None:
        raise RequestEmailError(
            f"Request email already recorded: {request_id}"
        )

    session.add(
        RequestEmail(
            request_id=request_id,
            sender=sender,
            recipient=recipient,
            subject=subject,
            body_text=body_text,
            sent_at=sent_at.astimezone(UTC),
            sent_by=sent_by,
            signer_name=signer.name,
            signer_title=signer.title,
        )
    )
    session.flush()


def has_request_email_table(session: Session) -> bool:
    """Return whether the database has the table (newer databases)."""
    return inspect(session.connection()).has_table(REQUEST_EMAIL_TABLE)


def load_request_email(
    session: Session,
    request_id: str,
) -> StoredRequestEmail | None:
    """Return the email of one request, or None.

    None also for a database created before the table existed and
    opened read-only, where the table cannot be added.
    """
    if not has_request_email_table(session):
        return None

    stored = session.get(RequestEmail, request_id)

    if stored is None:
        return None

    return StoredRequestEmail(
        request_id=stored.request_id,
        sender=stored.sender,
        recipient=stored.recipient,
        subject=stored.subject,
        body_text=stored.body_text,
        sent_at=(
            stored.sent_at.replace(tzinfo=UTC)
            if stored.sent_at.tzinfo is None
            else stored.sent_at.astimezone(UTC)
        ),
        sent_by=stored.sent_by,
        signer_name=stored.signer_name,
        signer_title=stored.signer_title,
    )
