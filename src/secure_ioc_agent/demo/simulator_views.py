"""Data shown by the simulator console: choices, previews and mail lists."""

from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import format_datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.email_address import (
    EmailAddressValidationError,
    normalize_email_address,
)
from secure_ioc_agent.backend.models import (
    Customer,
    CustomerStatus,
    ProposedAction,
    ReceivedMessage,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.repositories import (
    ValidationRequestDetails,
    get_validation_request,
)
from secure_ioc_agent.backend.request_lifecycle import OPEN_REQUEST_STATUSES
from secure_ioc_agent.backend.sender_validation import (
    MessageSenderValidationError,
    validate_stored_message_sender,
)
from secure_ioc_agent.backend.validation_request_service import (
    IndicatorListParseResult,
    contact_valid_at,
)
from secure_ioc_agent.demo.mailbox import (
    COMPANY_SENDER,
    MailboxError,
    MailboxListing,
    MailFolder,
    ParsedEmail,
    SimulatedMailbox,
    parse_email,
)

MAX_LISTED_MESSAGES = 100


EMPTY_TEXT = ""


TYPE_LABELS = {"IPV4": "IPv4", "SHA256": "SHA-256"}


@dataclass(frozen=True, slots=True)
class CustomerChoice:
    customer_id: str
    name: str
    active: bool
    recipient: str | None


@dataclass(frozen=True, slots=True)
class RequestChoice:
    request_id: str
    customer_name: str
    status: str


@dataclass(frozen=True, slots=True)
class PreviewRow:
    key: str
    type_label: str
    value: str
    selected_action: str


@dataclass(frozen=True, slots=True)
class MailRow:
    folder: str
    name: str
    reference: str
    customer_name: str
    counterpart: str
    subject: str
    date: str
    status: str
    authorized: bool | None
    file_mismatch: bool = False


def is_closed_request(session: Session, request_id: str) -> bool:
    """Return whether the request exists and is no longer open."""
    stored = session.get(ValidationRequest, request_id)

    return (
        stored is not None
        and stored.status is ValidationRequestStatus.CLOSED
    )


def preview_rows(
    parsed: IndicatorListParseResult | None,
    chosen: dict[str, str],
) -> list[PreviewRow]:
    if parsed is None:
        return []

    allowed = {action.value for action in ProposedAction}

    return [
        PreviewRow(
            key=line.key,
            type_label=TYPE_LABELS[line.indicator.indicator_type.value],
            value=str(line.indicator.value),
            selected_action=(
                chosen[line.key]
                if chosen.get(line.key) in allowed
                else line.default_action.value
            ),
        )
        for line in parsed.accepted
    ]


def load_customers(session: Session, now: datetime) -> list[CustomerChoice]:
    choices: list[CustomerChoice] = []

    for customer in session.scalars(select(Customer).order_by(Customer.id)):
        recipient = next(
            (
                contact.normalized_email
                for contact in sorted(customer.contacts, key=lambda c: c.id)
                if contact_valid_at(contact, now)
            ),
            None,
        )
        choices.append(
            CustomerChoice(
                customer_id=customer.id,
                name=customer.name,
                active=customer.status is CustomerStatus.ACTIVE,
                recipient=recipient,
            )
        )

    return choices


def list_open_requests(session: Session) -> list[RequestChoice]:
    return [
        RequestChoice(
            request_id=item.id,
            customer_name=item.customer.name,
            status=item.status.value,
        )
        for item in session.scalars(
            select(ValidationRequest)
            .where(ValidationRequest.status.in_(OPEN_REQUEST_STATUSES))
            .order_by(ValidationRequest.id.desc())
        )
    ]


def open_request_details(
    session: Session,
    request_id: str,
) -> ValidationRequestDetails | None:
    if not request_id:
        return None

    details = get_validation_request(session, request_id)

    if details is None or details.status not in OPEN_REQUEST_STATUSES:
        return None

    return details


def received_email(mailbox: SimulatedMailbox, request_id: str) -> str | None:
    """Return the body of the email sent for a request, if it is readable."""
    parsed = _safe_parse(mailbox, MailFolder.OUTBOX, f"{request_id}.eml")

    return parsed.body if parsed is not None else None


def _safe_parse(mailbox: SimulatedMailbox, folder: MailFolder, name: str) -> ParsedEmail | None:
    try:
        return parse_email(mailbox.read(folder, name))
    except MailboxError:
        return None


def hidden_count(listing: MailboxListing, shown: int) -> int:
    """Return how many conforming files are not in the table."""
    return max(listing.total_files - shown, 0)


def file_matches(parsed: ParsedEmail | None, stored: ReceivedMessage) -> bool:
    """Return whether a file carries the message registered under its name."""
    if parsed is None:
        return False

    try:
        file_sender = normalize_email_address(parsed.sender)
    except EmailAddressValidationError:
        return False

    return (
        file_sender.casefold() == stored.sender.casefold()
        and parsed.subject.strip() == stored.subject
        and parsed.body.strip() == stored.body_text
    )


def stored_as_email(
    stored: ReceivedMessage,
    parsed: ParsedEmail | None,
) -> ParsedEmail:
    """Return the registered message in the shape of a parsed email."""
    return ParsedEmail(
        sender=stored.sender,
        recipients=(COMPANY_SENDER,),
        subject=stored.subject,
        date=_stored_date(stored),
        message_id=parsed.message_id if parsed else EMPTY_TEXT,
        body=stored.body_text,
    )


def _stored_date(stored: ReceivedMessage) -> str:
    received_at = stored.received_at

    if received_at.tzinfo is None:
        received_at = received_at.replace(tzinfo=UTC)

    return format_datetime(received_at.astimezone(UTC))


def outbox_rows(
    session: Session,
    mailbox: SimulatedMailbox,
    listing: MailboxListing,
) -> list[MailRow]:
    rows: list[MailRow] = []

    for entry in listing.entries[:MAX_LISTED_MESSAGES]:
        parsed = _safe_parse(mailbox, MailFolder.OUTBOX, entry.name)
        request_id = entry.name.removesuffix(".eml")
        stored = session.get(ValidationRequest, request_id)
        rows.append(
            MailRow(
                folder=MailFolder.OUTBOX.value,
                name=entry.name,
                reference=request_id,
                customer_name=stored.customer.name if stored else EMPTY_TEXT,
                counterpart=", ".join(parsed.recipients) if parsed else "illeggibile",
                subject=parsed.subject if parsed else "illeggibile",
                date=parsed.date if parsed else EMPTY_TEXT,
                status=stored.status.value if stored else "non registrata",
                authorized=None,
            )
        )

    return rows


def inbox_rows(
    session: Session,
    mailbox: SimulatedMailbox,
    listing: MailboxListing,
) -> list[MailRow]:
    rows: list[MailRow] = []

    for entry in listing.entries[:MAX_LISTED_MESSAGES]:
        parsed = _safe_parse(mailbox, MailFolder.INBOX, entry.name)
        message_id = entry.name.removesuffix(".eml")
        stored = session.get(ReceivedMessage, message_id)
        authorized: bool | None = None
        mismatch = stored is not None and not file_matches(parsed, stored)

        # The badge refers to the registered sender: it is shown only when
        # the file is the message registered under its name.
        if stored is not None and stored.request_id is not None and not mismatch:
            try:
                authorized = validate_stored_message_sender(
                    session=session, message_id=message_id
                ).result.valid_at_message_time
            except MessageSenderValidationError:
                authorized = None

        if stored is not None:
            counterpart = stored.sender
            subject = stored.subject
            date = _stored_date(stored)
        else:
            counterpart = parsed.sender if parsed else "illeggibile"
            subject = parsed.subject if parsed else "illeggibile"
            date = parsed.date if parsed else EMPTY_TEXT

        rows.append(
            MailRow(
                folder=MailFolder.INBOX.value,
                name=entry.name,
                reference=(stored.request_id or EMPTY_TEXT) if stored else EMPTY_TEXT,
                customer_name=_message_customer(session, stored),
                counterpart=counterpart,
                subject=subject,
                date=date,
                status=(
                    stored.processing_status.value if stored else "non registrato"
                ),
                authorized=authorized,
                file_mismatch=mismatch,
            )
        )

    return rows


def _message_customer(session: Session, stored: ReceivedMessage | None) -> str:
    if stored is None or stored.request_id is None:
        return EMPTY_TEXT

    validation_request = session.get(ValidationRequest, stored.request_id)

    return validation_request.customer.name if validation_request else EMPTY_TEXT
