"""Creation of validation requests from a list of IOC written by an analyst.

The list is plain text, one indicator per line. Every line goes through
the same extractor and validator used for received messages; only IPv4
and SHA-256 values are kept. Domains, URLs and anything else are
discarded with a reason, duplicates are merged. The request, its
indicators and its SENT status are written in the caller's transaction:
nothing is committed here.
"""

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.identifiers import next_sequential_identifier
from secure_ioc_agent.backend.models import (
    Customer,
    CustomerContact,
    CustomerStatus,
    IndicatorRecord,
    ProposedAction,
    RequestIndicator,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.request_lifecycle import change_request_status
from secure_ioc_agent.ingestion.defang import refang
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType
from secure_ioc_agent.ingestion.indicator_extractor import extract_indicators

MAX_REQUEST_INDICATORS = 50
MAX_REQUEST_NOTE_CHARACTERS = 500
MAX_INDICATOR_TEXT_CHARACTERS = 20_000
MAX_INDICATOR_LINES = 200
MAX_INDICATOR_LINE_CHARACTERS = 200
_SHOWN_LINE_CHARACTERS = 120

_URL_PATTERN = re.compile(
    r"^(?:[A-Za-z][A-Za-z0-9+.-]*:)?//|^hxxps?:",
    re.IGNORECASE,
)
_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DOMAIN_PATTERN = re.compile(
    r"^(?=[^/]*[A-Za-z])[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\.?$"
)
_IPV4_LIKE_PATTERN = re.compile(r"^[0-9]+(?:\.[0-9]+){1,5}$")
_IPV6_LIKE_PATTERN = re.compile(r"^[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*$")
_HEX_PATTERN = re.compile(r"^[0-9A-Fa-f]+$")
_OTHER_HASH_NAMES = {32: "MD5", 40: "SHA-1", 128: "SHA-512"}


class RequestCreationError(ValueError):
    """Raised when a validation request cannot be created."""


@dataclass(frozen=True, slots=True)
class AcceptedIndicatorLine:
    """A recognized IPv4 or SHA-256 indicator and its default action."""

    line_number: int
    indicator: Indicator
    default_action: ProposedAction

    @property
    def key(self) -> str:
        """Return the stable form field key of this indicator."""
        return indicator_key(self.indicator)


@dataclass(frozen=True, slots=True)
class RejectedIndicatorLine:
    """A line discarded from the list, with the reason shown to the user."""

    line_number: int
    text: str
    reason: str


@dataclass(frozen=True, slots=True)
class IndicatorListParseResult:
    """Outcome of reading the list: accepted, discarded and merged lines."""

    accepted: tuple[AcceptedIndicatorLine, ...]
    rejected: tuple[RejectedIndicatorLine, ...]
    merged_duplicates: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class RequestedIndicator:
    """One indicator of a new request with the action proposed for it."""

    indicator: Indicator
    proposed_action: ProposedAction


@dataclass(frozen=True, slots=True)
class CreatedValidationRequest:
    """Data of a created request, enough to write the email to the customer."""

    request_id: str
    customer_id: str
    customer_name: str
    recipient_contact_id: str
    recipient_email: str
    indicators: tuple[RequestedIndicator, ...]
    note: str | None
    created_at: datetime


RequestSender = Callable[[CreatedValidationRequest], None]


def indicator_key(indicator: Indicator) -> str:
    """Return TYPE:value, the key used for the proposed action."""
    return f"{indicator.indicator_type.value}:{indicator.value}"


def default_action_for(indicator: Indicator) -> ProposedAction:
    """Propose blocking addresses and reviewing files by default."""
    if indicator.indicator_type is IndicatorType.IPV4:
        return ProposedAction.BLOCK

    return ProposedAction.REVIEW


def parse_indicator_lines(raw_text: object) -> IndicatorListParseResult:
    """Read one indicator per line; defanged IPv4 forms are accepted."""
    if not isinstance(raw_text, str):
        raise RequestCreationError("L'elenco degli IOC deve essere testo")

    if len(raw_text) > MAX_INDICATOR_TEXT_CHARACTERS:
        raise RequestCreationError(
            "L'elenco degli IOC supera "
            f"{MAX_INDICATOR_TEXT_CHARACTERS} caratteri"
        )

    lines = raw_text.splitlines()

    if len(lines) > MAX_INDICATOR_LINES:
        raise RequestCreationError(
            f"L'elenco degli IOC supera {MAX_INDICATOR_LINES} righe"
        )

    accepted: list[AcceptedIndicatorLine] = []
    rejected: list[RejectedIndicatorLine] = []
    merged: list[int] = []
    seen: set[Indicator] = set()

    for line_number, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()

        if not line:
            continue

        indicator, reason = _read_line(line)

        if indicator is None:
            rejected.append(
                RejectedIndicatorLine(
                    line_number=line_number,
                    text=line[:_SHOWN_LINE_CHARACTERS],
                    reason=reason,
                )
            )
            continue

        if indicator in seen:
            merged.append(line_number)
            continue

        seen.add(indicator)
        accepted.append(
            AcceptedIndicatorLine(
                line_number=line_number,
                indicator=indicator,
                default_action=default_action_for(indicator),
            )
        )

    if len(accepted) > MAX_REQUEST_INDICATORS:
        raise RequestCreationError(
            f"Una richiesta può contenere al massimo {MAX_REQUEST_INDICATORS} "
            f"IOC: ne sono stati riconosciuti {len(accepted)}"
        )

    return IndicatorListParseResult(
        accepted=tuple(accepted),
        rejected=tuple(rejected),
        merged_duplicates=tuple(merged),
    )


def parse_proposed_actions(
    parsed: IndicatorListParseResult,
    raw_actions: Mapping[str, object],
) -> tuple[RequestedIndicator, ...]:
    """Pair every accepted indicator with an action from the closed set."""
    requested: list[RequestedIndicator] = []

    for line in parsed.accepted:
        raw_action = raw_actions.get(line.key)

        if not isinstance(raw_action, str):
            raise RequestCreationError(
                f"Azione proposta mancante per {line.key}"
            )

        try:
            action = ProposedAction(raw_action)
        except ValueError as exc:
            raise RequestCreationError(
                f"Azione proposta non ammessa per {line.key}"
            ) from exc

        requested.append(
            RequestedIndicator(indicator=line.indicator, proposed_action=action)
        )

    return tuple(requested)


def normalize_request_note(raw_note: object) -> str | None:
    """Return the optional note: at most 500 characters, plain lines."""
    if raw_note is None:
        return None

    if not isinstance(raw_note, str):
        raise RequestCreationError("La nota deve essere testo")

    note = raw_note.replace("\r\n", "\n").replace("\r", "\n").strip()

    if not note:
        return None

    if len(note) > MAX_REQUEST_NOTE_CHARACTERS:
        raise RequestCreationError(
            "La nota supera "
            f"{MAX_REQUEST_NOTE_CHARACTERS} caratteri"
        )

    if any(
        not character.isprintable() and character not in "\n\t"
        for character in note
    ):
        raise RequestCreationError(
            "La nota contiene caratteri di controllo"
        )

    return note


def create_validation_request(
    session: Session,
    customer_id: object,
    indicators: Sequence[RequestedIndicator],
    note: object,
    at_time: datetime,
    send: RequestSender,
) -> CreatedValidationRequest:
    """Create a request, hand it to ``send`` and mark it SENT.

    ``send`` writes the email to the customer; when it raises, nothing
    of the request is kept once the caller rolls the session back. The
    caller commits only after ``send`` and its own audit have succeeded.
    """
    if at_time.tzinfo is None:
        raise RequestCreationError("Server time must be timezone-aware")

    now = at_time.astimezone(UTC)
    customer = _require_active_customer(session, customer_id)
    contact = _first_valid_contact(session, customer.id, now)
    validated_note = normalize_request_note(note)
    requested = _validate_requested_indicators(indicators)

    request_id = next_sequential_identifier(
        session, ValidationRequest.id, "REQ"
    )
    validation_request = ValidationRequest(
        id=request_id,
        customer_id=customer.id,
        status=ValidationRequestStatus.CREATED,
        created_at=now,
    )
    session.add(validation_request)
    session.flush()

    for item in requested:
        record = _indicator_record(session, item.indicator, now)
        session.add(
            RequestIndicator(
                request_id=request_id,
                indicator_id=record.id,
                proposed_action=item.proposed_action,
            )
        )

    session.flush()

    created = CreatedValidationRequest(
        request_id=request_id,
        customer_id=customer.id,
        customer_name=customer.name,
        recipient_contact_id=contact.id,
        recipient_email=contact.normalized_email,
        indicators=requested,
        note=validated_note,
        created_at=now,
    )

    send(created)

    change_request_status(
        validation_request,
        ValidationRequestStatus.SENT,
        at_time=now,
    )
    session.flush()

    return created


def _read_line(line: str) -> tuple[Indicator | None, str]:
    """Return the indicator of a line, or the reason it is discarded."""
    if len(line) > MAX_INDICATOR_LINE_CHARACTERS:
        return None, "riga troppo lunga"

    refanged = refang(line)
    candidates = extract_indicators(refanged)

    if len(candidates) == 1:
        candidate = candidates[0]
        written = (
            refanged.lower()
            if candidate.indicator_type is IndicatorType.SHA256
            else refanged
        )

        if written == candidate.value:
            return candidate, ""

    return None, _rejection_reason(refanged, len(candidates))


def _rejection_reason(value: str, candidate_count: int) -> str:
    """Explain why a line is not a supported indicator."""
    unsupported = "tipo non supportato: solo IPv4 e SHA-256"

    if _URL_PATTERN.search(value) or "/" in value:
        return f"URL, {unsupported}"

    if _EMAIL_PATTERN.fullmatch(value):
        return f"indirizzo email, {unsupported}"

    if candidate_count > 1 or len(value.split()) > 1:
        return "una riga deve contenere un solo IOC"

    if _IPV4_LIKE_PATTERN.fullmatch(value):
        return "indirizzo IPv4 non valido o non in forma canonica"

    if _HEX_PATTERN.fullmatch(value):
        other_hash = _OTHER_HASH_NAMES.get(len(value))

        if other_hash is not None:
            return f"hash {other_hash}, {unsupported}"

        return "hash di lunghezza non valida"

    if _IPV6_LIKE_PATTERN.fullmatch(value):
        return f"indirizzo IPv6, {unsupported}"

    if _DOMAIN_PATTERN.fullmatch(value):
        return f"dominio, {unsupported}"

    return "valore non riconosciuto"


def _require_active_customer(
    session: Session,
    raw_customer_id: object,
) -> Customer:
    if not isinstance(raw_customer_id, str) or not raw_customer_id.strip():
        raise RequestCreationError("Cliente non indicato")

    customer = session.get(Customer, raw_customer_id.strip())

    if customer is None:
        raise RequestCreationError("Cliente inesistente")

    if customer.status is not CustomerStatus.ACTIVE:
        raise RequestCreationError(
            f"Il cliente {customer.id} non è attivo"
        )

    return customer


def _first_valid_contact(
    session: Session,
    customer_id: str,
    now: datetime,
) -> CustomerContact:
    """Return the first contact authorized at ``now``, by contact ID."""
    contacts = session.scalars(
        select(CustomerContact)
        .where(
            CustomerContact.customer_id == customer_id,
            CustomerContact.is_authorized.is_(True),
        )
        .order_by(CustomerContact.id)
    )

    for contact in contacts:
        if contact_valid_at(contact, now):
            return contact

    raise RequestCreationError(
        f"Il cliente {customer_id} non ha un contatto autorizzato valido ora"
    )


def contact_valid_at(contact: CustomerContact, moment: datetime) -> bool:
    """Return whether an authorized contact is within its validity window."""
    valid_from = _as_utc(contact.valid_from)
    valid_until = (
        _as_utc(contact.valid_until)
        if contact.valid_until is not None
        else None
    )

    return (
        contact.is_authorized
        and valid_from <= moment
        and (valid_until is None or moment < valid_until)
    )


def _validate_requested_indicators(
    indicators: Sequence[RequestedIndicator],
) -> tuple[RequestedIndicator, ...]:
    requested = tuple(indicators)

    if not requested:
        raise RequestCreationError("La richiesta non contiene IOC validi")

    if len(requested) > MAX_REQUEST_INDICATORS:
        raise RequestCreationError(
            f"Una richiesta può contenere al massimo {MAX_REQUEST_INDICATORS} "
            "IOC"
        )

    seen: set[Indicator] = set()

    for item in requested:
        if not isinstance(item, RequestedIndicator) or not isinstance(
            item.indicator, Indicator
        ):
            raise RequestCreationError("IOC non validato")

        if not isinstance(item.proposed_action, ProposedAction):
            raise RequestCreationError("Azione proposta non ammessa")

        if item.indicator in seen:
            raise RequestCreationError(
                f"IOC ripetuto: {indicator_key(item.indicator)}"
            )

        seen.add(item.indicator)

    return requested


def _indicator_record(
    session: Session,
    indicator: Indicator,
    now: datetime,
) -> IndicatorRecord:
    """Reuse the stored indicator or create it with a new IOC- ID."""
    existing = session.scalar(
        select(IndicatorRecord).where(
            IndicatorRecord.indicator_type == indicator.indicator_type,
            IndicatorRecord.normalized_value == indicator.value,
        )
    )

    if existing is not None:
        return existing

    record = IndicatorRecord.from_indicator(
        record_id=next_sequential_identifier(
            session, IndicatorRecord.id, "IOC"
        ),
        indicator=indicator,
    )
    record.created_at = now
    session.add(record)
    session.flush()

    return record


def _as_utc(value: datetime) -> datetime:
    """Read SQLite timestamps, stored without zone, as UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)

    return value.astimezone(UTC)
