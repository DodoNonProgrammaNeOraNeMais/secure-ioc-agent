"""Create deterministic synthetic data for agent demonstrations."""

import argparse
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import cast

from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.models import (
    Customer,
    CustomerContact,
    CustomerStatus,
    IndicatorRecord,
    MessageProcessingStatus,
    ProposedAction,
    ReceivedMessage,
    RequestIndicator,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType
from secure_ioc_agent.mcp_server.read_stdio import build_database_url
from secure_ioc_agent.web.user_messages import user_message

CUSTOMER_ID = "CUS-0001"
CUSTOMER_NAME = "Resegone Retail S.r.l."
CONTACT_ID = "CON-0001"
CONTACT_EMAIL = "security@resegoneretail.example"
CONTACT_VALID_FROM = datetime(2026, 11, 1, 0, 0, tzinfo=UTC)
REQUEST_ID = "REQ-0001"
MESSAGE_ID = "MSG-0001"
IPV4_INDICATOR_ID = "IOC-0001"
SHA256_INDICATOR_ID = "IOC-0002"
IPV4_VALUE = "203.0.113.18"
# SHA-256 of the fixed ASCII string
# "secure-ioc-agent demo sample: REQ-0001 IOC-0002", computed once and
# written as a literal so that the demo value never changes.
SHA256_VALUE = (
    "97a6db28f72362f0276aa9b80e1351ea5d9e83f4bf3694f2a36fd5488dca5c08"
)
MESSAGE_SENDER = CONTACT_EMAIL
MESSAGE_SUBJECT = "Risposta alla richiesta REQ-0001"
# The customer's reply, in the customer's own voice. Both indicators stay
# quoted because message eligibility requires it. They are written in
# plain form: the correlate_message_indicators tool, unlike the
# eligibility check, does not read defanged values.
MESSAGE_BODY = (
    "Buongiorno,\n"
    "\n"
    f"in riferimento alla vostra richiesta {REQUEST_ID} abbiamo fatto le "
    "verifiche con i colleghi della rete.\n"
    "\n"
    f"L'indirizzo {IPV4_VALUE} non corrisponde a nessun nostro "
    "sistema né a un nostro fornitore: per noi potete bloccarlo.\n"
    "\n"
    "Per il file con SHA-256\n"
    f"{SHA256_VALUE}\n"
    "vi chiediamo invece di non bloccarlo ancora. Potrebbe far parte del "
    "gestionale di cassa e dobbiamo prima verificarlo con il fornitore "
    "del software. Vi aggiorniamo appena abbiamo una risposta.\n"
    "\n"
    "Grazie e buon lavoro,\n"
    "Ufficio IT\n"
    "Resegone Retail S.r.l."
)
OUTDATED_DATABASE_HINT = (
    "The database was probably created with an earlier version of the "
    "demo data: create a new database file, no automatic migration is "
    "performed"
)
MESSAGE_SOURCE_HASH = "f" * 64
DEMO_TIMESTAMP = datetime(2026, 11, 8, 15, 30, tzinfo=UTC)


class DemoSeedError(RuntimeError):
    """Raised when demo data cannot be created safely."""


class DemoSeedStatus(StrEnum):
    """Possible outcomes of one demo seed operation."""

    CREATED = "CREATED"
    UPGRADED = "UPGRADED"
    ALREADY_PRESENT = "ALREADY_PRESENT"


@dataclass(frozen=True, slots=True)
class DemoSeedResult:
    """Immutable summary of one demo seed operation."""

    status: DemoSeedStatus
    customer_id: str
    contact_id: str
    request_id: str
    message_id: str
    indicator_ids: tuple[str, ...]


def seed_demo_database(
    session_factory: sessionmaker[Session],
) -> DemoSeedResult:
    """Create or safely upgrade the deterministic demo graph."""
    with session_factory() as session:
        try:
            existing_entities = _load_existing_entities(session)

            if all(existing_entities.values()):
                _verify_existing_demo_data(session)
                return _create_seed_result(DemoSeedStatus.ALREADY_PRESENT)

            if _is_legacy_demo_without_contact(existing_entities):
                _verify_existing_demo_data(session, require_contact=False)
                customer = session.get(Customer, CUSTOMER_ID)
                if customer is None:
                    raise DemoSeedError("Legacy demo customer was not found")
                session.add(_create_contact(customer))
                session.commit()
                return _create_seed_result(DemoSeedStatus.UPGRADED)

            if any(existing_entities.values()):
                existing_names = sorted(
                    name for name, exists in existing_entities.items() if exists
                )
                raise DemoSeedError(
                    "Demo seed found a partial existing data set: "
                    + ", ".join(existing_names)
                )

            customer = Customer(
                id=CUSTOMER_ID,
                name=CUSTOMER_NAME,
                status=CustomerStatus.ACTIVE,
            )
            contact = _create_contact(customer)
            validation_request = ValidationRequest(
                id=REQUEST_ID,
                customer=customer,
                status=ValidationRequestStatus.AWAITING_RESPONSE,
            )
            ipv4_record = IndicatorRecord.from_indicator(
                record_id=IPV4_INDICATOR_ID,
                indicator=Indicator(
                    indicator_type=IndicatorType.IPV4,
                    value=IPV4_VALUE,
                ),
            )
            sha256_record = IndicatorRecord.from_indicator(
                record_id=SHA256_INDICATOR_ID,
                indicator=Indicator(
                    indicator_type=IndicatorType.SHA256,
                    value=SHA256_VALUE,
                ),
            )
            validation_request.indicator_links.extend(
                [
                    RequestIndicator(
                        indicator=ipv4_record,
                        proposed_action=ProposedAction.BLOCK,
                    ),
                    RequestIndicator(
                        indicator=sha256_record,
                        proposed_action=ProposedAction.REVIEW,
                    ),
                ]
            )
            message = ReceivedMessage(
                id=MESSAGE_ID,
                validation_request=validation_request,
                sender=MESSAGE_SENDER,
                subject=MESSAGE_SUBJECT,
                body_text=MESSAGE_BODY,
                source_hash=MESSAGE_SOURCE_HASH,
                received_at=DEMO_TIMESTAMP,
                processing_status=MessageProcessingStatus.RECEIVED,
            )
            session.add(contact)
            session.add(message)
            session.commit()
        except Exception:
            session.rollback()
            raise

    return _create_seed_result(DemoSeedStatus.CREATED)


def _create_contact(customer: Customer) -> CustomerContact:
    """Create the deterministic authorized customer contact."""
    return CustomerContact(
        id=CONTACT_ID,
        customer=customer,
        display_email=CONTACT_EMAIL,
        normalized_email=CONTACT_EMAIL,
        is_authorized=True,
        valid_from=CONTACT_VALID_FROM,
        valid_until=None,
    )


def _create_seed_result(status: DemoSeedStatus) -> DemoSeedResult:
    """Create one immutable seed summary."""
    return DemoSeedResult(
        status=status,
        customer_id=CUSTOMER_ID,
        contact_id=CONTACT_ID,
        request_id=REQUEST_ID,
        message_id=MESSAGE_ID,
        indicator_ids=(IPV4_INDICATOR_ID, SHA256_INDICATOR_ID),
    )


def _load_existing_entities(session: Session) -> dict[str, bool]:
    """Return the existence state of every demo entity."""
    return {
        "customer": session.get(Customer, CUSTOMER_ID) is not None,
        "contact": session.get(CustomerContact, CONTACT_ID) is not None,
        "validation_request": session.get(ValidationRequest, REQUEST_ID) is not None,
        "message": session.get(ReceivedMessage, MESSAGE_ID) is not None,
        "ipv4_indicator": session.get(IndicatorRecord, IPV4_INDICATOR_ID) is not None,
        "sha256_indicator": session.get(IndicatorRecord, SHA256_INDICATOR_ID) is not None,
    }


def _is_legacy_demo_without_contact(existing_entities: dict[str, bool]) -> bool:
    """Detect the old complete seed that lacks only CON-0001."""
    return (
        existing_entities.get("customer") is True
        and existing_entities.get("contact") is False
        and existing_entities.get("validation_request") is True
        and existing_entities.get("message") is True
        and existing_entities.get("ipv4_indicator") is True
        and existing_entities.get("sha256_indicator") is True
    )


def _verify_existing_demo_data(
    session: Session,
    *,
    require_contact: bool = True,
) -> None:
    """Verify that existing deterministic IDs contain expected data."""
    customer = session.get(Customer, CUSTOMER_ID)
    request = session.get(ValidationRequest, REQUEST_ID)
    message = session.get(ReceivedMessage, MESSAGE_ID)
    ipv4_record = session.get(IndicatorRecord, IPV4_INDICATOR_ID)
    sha256_record = session.get(IndicatorRecord, SHA256_INDICATOR_ID)

    if any(value is None for value in (customer, request, message, ipv4_record, sha256_record)):
        raise DemoSeedError("Existing demo data is incomplete")

    customer = cast(Customer, customer)
    request = cast(ValidationRequest, request)
    message = cast(ReceivedMessage, message)
    ipv4_record = cast(IndicatorRecord, ipv4_record)
    sha256_record = cast(IndicatorRecord, sha256_record)

    if customer.name != CUSTOMER_NAME or customer.status is not CustomerStatus.ACTIVE:
        raise DemoSeedError("Existing demo customer differs from the deterministic seed")
    if request.customer_id != CUSTOMER_ID:
        raise DemoSeedError("Existing demo request belongs to an unexpected customer")
    if message.request_id != REQUEST_ID or message.sender != MESSAGE_SENDER:
        raise DemoSeedError("Existing demo message differs from the deterministic seed")
    if (
        ipv4_record.normalized_value != IPV4_VALUE
        or sha256_record.normalized_value != SHA256_VALUE
    ):
        raise DemoSeedError(
            "Existing demo indicators differ from the deterministic seed. "
            + OUTDATED_DATABASE_HINT
        )
    if message.subject != MESSAGE_SUBJECT or message.body_text != MESSAGE_BODY:
        raise DemoSeedError(
            "Existing demo message text differs from the deterministic seed. "
            + OUTDATED_DATABASE_HINT
        )

    if require_contact:
        contact = session.get(CustomerContact, CONTACT_ID)
        if contact is None:
            raise DemoSeedError("Existing demo contact was not found")
        if (
            contact.customer_id != CUSTOMER_ID
            or contact.display_email != CONTACT_EMAIL
            or contact.normalized_email != CONTACT_EMAIL
            or contact.is_authorized is not True
            or _as_utc(contact.valid_from) != CONTACT_VALID_FROM
            or contact.valid_until is not None
        ):
            raise DemoSeedError("Existing demo contact differs from the deterministic seed")


def _as_utc(raw_value: datetime) -> datetime:
    """Interpret SQLite naive datetimes as stored UTC values."""
    if raw_value.tzinfo is None:
        return raw_value.replace(tzinfo=UTC)

    return raw_value.astimezone(UTC)


def _validate_database_path(raw_value: str) -> Path:
    """Validate one local SQLite database destination."""
    path = Path(raw_value).expanduser().resolve()
    if path.suffix.lower() not in {".db", ".sqlite", ".sqlite3"}:
        raise ValueError("Database path must use .db, .sqlite or .sqlite3")
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def parse_arguments() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Create deterministic synthetic data for Secure IOC Agent demonstrations."
    )
    parser.add_argument(
        "--database",
        required=True,
        help="Path to the local SQLite database file.",
    )
    return parser.parse_args()


def main() -> None:
    """Create, upgrade or verify the demo database."""
    arguments = parse_arguments()
    engine = None
    try:
        database_path = _validate_database_path(arguments.database)
        database_url = build_database_url(str(database_path))
        engine = create_sqlite_engine(database_url)
        create_database_schema(engine)
        session_factory = create_session_factory(engine)
        result = seed_demo_database(session_factory)

        print("=== SECURE IOC AGENT DEMO SEED ===")
        print(f"Stato: {result.status.value}")
        print(f"Database: {database_path}")
        print(f"Customer ID: {result.customer_id}")
        print(f"Contact ID: {result.contact_id}")
        print(f"Contact email: {CONTACT_EMAIL}")
        print(f"Contact valid from: {CONTACT_VALID_FROM.isoformat()}")
        print(f"Request ID: {result.request_id}")
        print(f"Message ID: {result.message_id}")
        print("Indicator ID: " + ", ".join(result.indicator_ids))
        print(f"IPv4: {IPV4_VALUE}")
        print(f"SHA-256: {SHA256_VALUE}")
    except (DemoSeedError, TypeError, ValueError) as exc:
        print(f"Errore: {user_message(exc)}", file=sys.stderr)
        raise SystemExit(1) from exc
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    main()
