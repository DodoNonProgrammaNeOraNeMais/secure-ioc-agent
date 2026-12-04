"""The two writing steps of the simulator: send a request, deliver a reply.

Both run in one database transaction. The audit event is written before
the commit; when anything fails, the transaction is rolled back and the
.eml file written by the same step is removed, so that its
server-generated name is free for the next attempt.

The reply follows the path of a message arrived from a mail gateway: the
.eml file is written to inbox/, read back from disk, parsed with a strict
policy and registered with ``register_received_message``. Nothing in the
database knows that the message was simulated.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.audit.console_audit import ConsoleAuditLog
from secure_ioc_agent.audit.models import AuditEventType
from secure_ioc_agent.backend.database import begin_immediate_transaction
from secure_ioc_agent.backend.email_address import (
    EmailAddressValidationError,
    normalize_email_address,
)
from secure_ioc_agent.backend.identifiers import next_sequential_identifier
from secure_ioc_agent.backend.message_ingestion import (
    MAX_MESSAGE_BYTES,
    register_received_message,
)
from secure_ioc_agent.backend.models import (
    CustomerContact,
    ReceivedMessage,
    ValidationRequest,
)
from secure_ioc_agent.backend.request_emails import (
    EmailSigner,
    record_request_email,
)
from secure_ioc_agent.backend.request_lifecycle import OPEN_REQUEST_STATUSES
from secure_ioc_agent.backend.validation_request_service import (
    CreatedValidationRequest,
    IndicatorListParseResult,
    RequestCreationError,
    RequestedIndicator,
    contact_valid_at,
    create_validation_request,
    parse_indicator_lines,
    parse_proposed_actions,
)
from secure_ioc_agent.demo.console_demo_data import (
    DEMO_SIGNATORIES,
    DemoSignatory,
)
from secure_ioc_agent.demo.mailbox import (
    COMPANY_SENDER,
    MailboxError,
    MailFolder,
    SimulatedMailbox,
    build_reply_email,
    build_request_email,
    parse_email,
    reply_subject,
    request_email_body,
    request_id_from_subject,
    request_subject,
)
from secure_ioc_agent.mcp_server.clock import Clock, read_clock

LOOKALIKE_SENDER_KEY = "lookalike"
MAX_CREATION_ATTEMPTS = 3
DEFAULT_SIGNATORY = DemoSignatory("Ufficio IT", "Referente della sicurezza")


class SimulatorError(ValueError):
    """Raised when a simulator step cannot be completed."""


@dataclass(frozen=True, slots=True)
class SentRequest:
    """Outcome of creating and sending a request."""

    request_id: str
    customer_id: str
    recipient_email: str
    outbox_file: str
    indicator_count: int
    eml_sha256: str
    discarded_lines: int


@dataclass(frozen=True, slots=True)
class SenderOption:
    """One sender of the closed list offered for a reply."""

    key: str
    address: str
    authorized_now: bool
    description: str


@dataclass(frozen=True, slots=True)
class DeliveredReply:
    """Outcome of delivering a reply to the system's mailbox."""

    message_id: str
    request_id: str
    sender: str
    inbox_file: str
    eml_sha256: str
    source_hash: str


def signatory_for(customer_id: str) -> DemoSignatory:
    """Return the person who signs the replies of a customer."""
    return DEMO_SIGNATORIES.get(customer_id, DEFAULT_SIGNATORY)


def create_and_send_request(
    session_factory: sessionmaker[Session],
    mailbox: SimulatedMailbox,
    audit_log: ConsoleAuditLog,
    clock: Clock,
    user_id: str,
    signer: EmailSigner,
    customer_id: object,
    indicator_text: object,
    raw_actions: Mapping[str, object],
    note: object,
    acknowledged_rejections: object,
) -> SentRequest:
    """Create a request, write its email to outbox/ and mark it SENT.

    The email is signed by ``signer`` (the account that creates the
    request) and stored in the database in the same transaction, with
    the text written to the .eml file.

    When lines of the list are discarded, the user must have seen them:
    ``acknowledged_rejections`` must state their number, as counted again
    here on the submitted text, or nothing is created.
    """
    now = read_clock(clock)
    parsed = parse_indicator_lines(indicator_text)
    require_rejections_acknowledged(parsed, acknowledged_rejections)
    requested = parse_proposed_actions(parsed, raw_actions)

    # The request ID is computed inside the transaction: a concurrent
    # creation may take it first. The whole transaction is then rolled
    # back and repeated with a new ID, as the plan server does.
    for attempt in range(1, MAX_CREATION_ATTEMPTS + 1):
        try:
            return _create_and_send_once(
                session_factory=session_factory,
                mailbox=mailbox,
                audit_log=audit_log,
                now=now,
                user_id=user_id,
                signer=signer,
                customer_id=customer_id,
                note=note,
                parsed=parsed,
                requested=requested,
            )
        except IntegrityError as exc:
            if attempt == MAX_CREATION_ATTEMPTS:
                raise RequestCreationError(
                    "un'altra creazione simultanea ha usato lo stesso "
                    "numero di richiesta: nulla è stato creato, riprovare"
                ) from exc
        except OperationalError as exc:
            raise RequestCreationError(
                "il database è occupato: nulla è stato creato, riprovare"
            ) from exc

    raise RequestCreationError("Richiesta non creata")


def _create_and_send_once(
    session_factory: sessionmaker[Session],
    mailbox: SimulatedMailbox,
    audit_log: ConsoleAuditLog,
    now: datetime,
    user_id: str,
    signer: EmailSigner,
    customer_id: object,
    note: object,
    parsed: IndicatorListParseResult,
    requested: tuple[RequestedIndicator, ...],
) -> SentRequest:
    """Run one complete creation transaction; see create_and_send_request."""
    written: list[tuple[Path, str]] = []

    def send(created: CreatedValidationRequest) -> None:
        data = build_request_email(created, now, signer)
        path = mailbox.write_new(MailFolder.OUTBOX, created.request_id, data)
        written.append((path, sha256(data).hexdigest()))

    with session_factory() as session:
        try:
            created = create_validation_request(
                session=session,
                customer_id=customer_id,
                indicators=requested,
                note=note,
                at_time=now,
                send=send,
            )
            path, eml_hash = written[0]
            record_request_email(
                session=session,
                request_id=created.request_id,
                sender=COMPANY_SENDER,
                recipient=created.recipient_email,
                subject=request_subject(created.request_id),
                body_text=request_email_body(created, signer),
                sent_at=now,
                sent_by=user_id,
                signer=signer,
            )
            audit_log.record(
                AuditEventType.VALIDATION_REQUEST_CREATED,
                success=True,
                details={
                    "user_id": user_id,
                    "request_id": created.request_id,
                    "customer_id": created.customer_id,
                    "indicator_count": len(created.indicators),
                    "discarded_lines": len(parsed.rejected),
                    "merged_duplicates": len(parsed.merged_duplicates),
                    "status": "SENT",
                    "sent_at": now.isoformat(),
                },
            )
            audit_log.record(
                AuditEventType.OUTBOUND_EMAIL_WRITTEN,
                success=True,
                details={
                    "user_id": user_id,
                    "request_id": created.request_id,
                    "file": f"{MailFolder.OUTBOX.value}/{path.name}",
                    "recipient": created.recipient_email,
                    "eml_sha256": eml_hash,
                },
            )
            session.commit()
        except BaseException as exc:
            session.rollback()

            for path, _ in written:
                _discard_after_failure(mailbox, path, exc)

            raise

    return SentRequest(
        request_id=created.request_id,
        customer_id=created.customer_id,
        recipient_email=created.recipient_email,
        outbox_file=path.name,
        indicator_count=len(created.indicators),
        eml_sha256=eml_hash,
        discarded_lines=len(parsed.rejected),
    )


def require_rejections_acknowledged(
    parsed: IndicatorListParseResult,
    acknowledged: object,
) -> None:
    """Refuse the creation unless the discarded lines were confirmed."""
    expected = len(parsed.rejected)

    # Without valid indicators the creation fails anyway, with its own
    # message.
    if expected == 0 or not parsed.accepted:
        return

    if isinstance(acknowledged, bool) or not isinstance(acknowledged, (str, int)):
        acknowledged = None

    if acknowledged is None or str(acknowledged).strip() != str(expected):
        raise RequestCreationError(
            f"{expected} righe dell'elenco sono state scartate: confermare "
            "di averle viste (casella sotto l'elenco delle righe scartate) "
            "prima di creare la richiesta"
        )


def reply_sender_options(
    session: Session,
    request_id: object,
    now: datetime,
) -> tuple[SenderOption, ...]:
    """Return the closed list of senders for a reply to a request.

    The customer's contacts, valid or not, and one address that is never
    authorized: the first contact's mailbox on a look-alike domain.
    """
    validation_request = _require_request(session, request_id)
    contacts = list(
        session.scalars(
            select(CustomerContact)
            .where(CustomerContact.customer_id == validation_request.customer_id)
            .order_by(CustomerContact.id)
        )
    )
    options = [
        SenderOption(
            key=f"contact:{contact.id}",
            address=contact.normalized_email,
            authorized_now=contact_valid_at(contact, now),
            description=(
                "contatto autorizzato"
                if contact_valid_at(contact, now)
                else "contatto non autorizzato ora (scaduto o revocato)"
            ),
        )
        for contact in contacts
    ]
    known = {contact.normalized_email.casefold() for contact in contacts}
    options.append(
        SenderOption(
            key=LOOKALIKE_SENDER_KEY,
            address=_lookalike_address(
                contacts[0].normalized_email if contacts else None,
                validation_request.customer_id,
                known,
            ),
            authorized_now=False,
            description="indirizzo non autorizzato con dominio simile",
        )
    )

    return tuple(options)


def deliver_customer_reply(
    session_factory: sessionmaker[Session],
    mailbox: SimulatedMailbox,
    audit_log: ConsoleAuditLog,
    clock: Clock,
    user_id: str,
    request_id: object,
    sender_key: object,
    body: object,
) -> DeliveredReply:
    """Write the reply to inbox/ and register it like a gateway would."""
    now = read_clock(clock)
    reply_body = normalize_reply_body(body)

    with session_factory() as session:
        # Write lock before reading the request status: a reply cannot be
        # registered on a request that a concurrent application is closing.
        try:
            begin_immediate_transaction(session)
        except OperationalError as exc:
            raise SimulatorError(
                "Il database è occupato: la risposta non è stata consegnata, "
                "riprovare"
            ) from exc

        validation_request = _require_request(session, request_id)

        if validation_request.status not in OPEN_REQUEST_STATUSES:
            raise SimulatorError(
                f"Richiesta chiusa: {validation_request.id} è in stato "
                f"{validation_request.status.value} e non accetta risposte"
            )

        sender = _chosen_sender(session, validation_request.id, sender_key, now)
        _require_within_limit(sender, validation_request.id, reply_body)

        message_id = next_sequential_identifier(
            session, ReceivedMessage.id, "MSG"
        )
        data = build_reply_email(
            sender=sender.address,
            request_id=validation_request.id,
            body=reply_body,
            at_time=now,
        )
        path = mailbox.write_new(MailFolder.INBOX, message_id, data)

        try:
            # From here on only the file on disk counts, as for a message
            # dropped into the folder by a mail gateway.
            stored = mailbox.read(MailFolder.INBOX, path.name)
            eml_hash = sha256(stored).hexdigest()
            parsed = parse_email(stored)
            referenced_request = request_id_from_subject(parsed.subject)

            if referenced_request is None:
                raise SimulatorError(
                    "L'oggetto del messaggio non cita una richiesta"
                )

            registered = register_received_message(
                session=session,
                message_id=message_id,
                request_id=referenced_request,
                sender=parsed.sender,
                subject=parsed.subject,
                body_text=parsed.body,
                received_at=now,
            )
            audit_log.record(
                AuditEventType.CUSTOMER_REPLY_DELIVERED,
                success=True,
                details={
                    "user_id": user_id,
                    "message_id": registered.message_id,
                    "request_id": referenced_request,
                    "file": f"{MailFolder.INBOX.value}/{path.name}",
                    "sender": registered.sender,
                    "sender_authorized_now": sender.authorized_now,
                    "eml_sha256": eml_hash,
                    "source_hash": registered.source_hash,
                },
            )
            session.commit()
        except BaseException as exc:
            session.rollback()
            _discard_after_failure(mailbox, path, exc)
            raise

    return DeliveredReply(
        message_id=registered.message_id,
        request_id=referenced_request,
        sender=registered.sender,
        inbox_file=path.name,
        eml_sha256=eml_hash,
        source_hash=registered.source_hash,
    )


def _discard_after_failure(
    mailbox: SimulatedMailbox,
    path: Path,
    failure: BaseException,
) -> None:
    """Remove the file of a failed step without hiding why it failed.

    The original exception stays the one raised to the caller; a failed
    cleanup is attached to it as a note.
    """
    try:
        mailbox.discard_written(path)
    except (MailboxError, OSError) as cleanup_error:
        failure.add_note(
            f"Il file {path.name} non è stato rimosso: {cleanup_error}"
        )


def normalize_reply_body(raw_body: object) -> str:
    """Return the reply text with normalized line endings."""
    if not isinstance(raw_body, str):
        raise SimulatorError("Il testo della risposta deve essere testo")

    body = raw_body.replace("\r\n", "\n").replace("\r", "\n").strip()

    if not body:
        raise SimulatorError("Il testo della risposta è vuoto")

    try:
        body.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise SimulatorError(
            "Il testo della risposta contiene caratteri non validi"
        ) from exc

    return body


def _require_within_limit(
    sender: SenderOption,
    request_id: str,
    body: str,
) -> None:
    """Apply the size limit of message registration before writing."""
    size = len(
        (sender.address + "\n" + reply_subject(request_id) + "\n" + body)
        .encode("utf-8")
    )

    if size > MAX_MESSAGE_BYTES:
        raise SimulatorError(
            f"Il messaggio supera il limite di {MAX_MESSAGE_BYTES} byte"
        )


def _require_request(session: Session, raw_request_id: object) -> ValidationRequest:
    if not isinstance(raw_request_id, str) or not raw_request_id.strip():
        raise SimulatorError("Richiesta non indicata")

    validation_request = session.get(ValidationRequest, raw_request_id.strip())

    if validation_request is None:
        raise SimulatorError("Richiesta inesistente")

    return validation_request


def _chosen_sender(
    session: Session,
    request_id: str,
    raw_key: object,
    now: datetime,
) -> SenderOption:
    if not isinstance(raw_key, str):
        raise SimulatorError("Mittente non ammesso")

    for option in reply_sender_options(session, request_id, now):
        if option.key == raw_key:
            return option

    raise SimulatorError("Mittente non ammesso")


def _lookalike_address(
    contact_email: str | None,
    customer_id: str,
    known: set[str],
) -> str:
    """Build an address on a domain similar to the customer's one."""
    if contact_email is None:
        local_part = "referente"
        labels = [customer_id.lower().replace("-", ""), "example"]
    else:
        local_part, domain = contact_email.rsplit("@", maxsplit=1)
        labels = domain.split(".")

    for suffix in ("-it", "-sicurezza", "-servizi"):
        candidate_labels = [labels[0][:50] + suffix, *labels[1:]]

        if candidate_labels[-1] != "example":
            candidate_labels.append("example")

        candidate = f"{local_part}@{'.'.join(candidate_labels)}"

        try:
            normalized = normalize_email_address(candidate)
        except EmailAddressValidationError:
            continue

        if normalized.casefold() not in known:
            return normalized

    raise RequestCreationError("Impossibile generare un mittente non autorizzato")

