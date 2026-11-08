"""Create deterministic synthetic data for agent demonstrations."""

import argparse
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.models import (
    Customer,
    CustomerStatus,
    IndicatorRecord,
    MessageProcessingStatus,
    ProposedAction,
    ReceivedMessage,
    RequestIndicator,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.schema import (
    create_database_schema,
)
from secure_ioc_agent.ingestion.indicator import (
    Indicator,
    IndicatorType,
)
from secure_ioc_agent.mcp_server.read_stdio import (
    build_database_url,
)

CUSTOMER_ID = "CUS-0001"
CUSTOMER_NAME = "Resegone Retail S.r.l."

REQUEST_ID = "REQ-0001"
MESSAGE_ID = "MSG-0001"

IPV4_INDICATOR_ID = "IOC-0001"
SHA256_INDICATOR_ID = "IOC-0002"

IPV4_VALUE = "203.0.113.18"
SHA256_VALUE = "a" * 64

MESSAGE_SENDER = "security@resegoneretail.example"
MESSAGE_SUBJECT = "Risposta alla richiesta REQ-0001"
MESSAGE_SOURCE_HASH = "f" * 64

DEMO_TIMESTAMP = datetime(
    2026,
    11,
    8,
    15,
    30,
    tzinfo=UTC,
)


class DemoSeedError(RuntimeError):
    """Raised when demo data cannot be created safely."""


class DemoSeedStatus(StrEnum):
    """Possible outcomes of one demo seed operation."""

    CREATED = "CREATED"
    ALREADY_PRESENT = "ALREADY_PRESENT"


@dataclass(frozen=True, slots=True)
class DemoSeedResult:
    """Immutable summary of one demo seed operation."""

    status: DemoSeedStatus
    customer_id: str
    request_id: str
    message_id: str
    indicator_ids: tuple[str, ...]


def seed_demo_database(
    session_factory: sessionmaker[Session],
) -> DemoSeedResult:
    """Create the complete deterministic demo graph atomically."""
    with session_factory() as session:
        try:
            existing_entities = _load_existing_entities(
                session
            )

            if all(existing_entities.values()):
                return DemoSeedResult(
                    status=DemoSeedStatus.ALREADY_PRESENT,
                    customer_id=CUSTOMER_ID,
                    request_id=REQUEST_ID,
                    message_id=MESSAGE_ID,
                    indicator_ids=(
                        IPV4_INDICATOR_ID,
                        SHA256_INDICATOR_ID,
                    ),
                )

            if any(existing_entities.values()):
                existing_names = sorted(
                    entity_name
                    for entity_name, exists
                    in existing_entities.items()
                    if exists
                )

                raise DemoSeedError(
                    "Demo seed found a partial existing "
                    "data set: "
                    + ", ".join(existing_names)
                )

            customer = Customer(
                id=CUSTOMER_ID,
                name=CUSTOMER_NAME,
                status=CustomerStatus.ACTIVE,
            )

            validation_request = ValidationRequest(
                id=REQUEST_ID,
                customer=customer,
                status=(
                    ValidationRequestStatus
                    .AWAITING_RESPONSE
                ),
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
                body_text=(
                    "Confermiamo il blocco "
                    f"dell'indirizzo IPv4 {IPV4_VALUE}. "
                    "Per l'indicatore SHA-256 "
                    f"{SHA256_VALUE} sono necessarie "
                    "ulteriori verifiche."
                ),
                source_hash=MESSAGE_SOURCE_HASH,
                received_at=DEMO_TIMESTAMP,
                processing_status=(
                    MessageProcessingStatus.RECEIVED
                ),
            )

            session.add(message)
            session.commit()
        except Exception:
            session.rollback()
            raise

    return DemoSeedResult(
        status=DemoSeedStatus.CREATED,
        customer_id=CUSTOMER_ID,
        request_id=REQUEST_ID,
        message_id=MESSAGE_ID,
        indicator_ids=(
            IPV4_INDICATOR_ID,
            SHA256_INDICATOR_ID,
        ),
    )


def _load_existing_entities(
    session: Session,
) -> dict[str, bool]:
    """Return the existence state of every demo entity."""
    return {
        "customer": (
            session.get(
                Customer,
                CUSTOMER_ID,
            )
            is not None
        ),
        "validation_request": (
            session.get(
                ValidationRequest,
                REQUEST_ID,
            )
            is not None
        ),
        "message": (
            session.get(
                ReceivedMessage,
                MESSAGE_ID,
            )
            is not None
        ),
        "ipv4_indicator": (
            session.get(
                IndicatorRecord,
                IPV4_INDICATOR_ID,
            )
            is not None
        ),
        "sha256_indicator": (
            session.get(
                IndicatorRecord,
                SHA256_INDICATOR_ID,
            )
            is not None
        ),
    }


def _validate_database_path(
    raw_value: str,
) -> Path:
    """Validate one local SQLite database destination."""
    path = Path(raw_value).expanduser().resolve()

    if path.suffix.lower() not in {
        ".db",
        ".sqlite",
        ".sqlite3",
    }:
        raise ValueError(
            "Database path must use .db, "
            ".sqlite or .sqlite3"
        )

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    return path


def parse_arguments() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description=(
            "Create deterministic synthetic data for "
            "Secure IOC Agent demonstrations."
        )
    )
    parser.add_argument(
        "--database",
        required=True,
        help="Path to the local SQLite database file.",
    )

    return parser.parse_args()


def main() -> None:
    """Create or verify the deterministic demo database."""
    arguments = parse_arguments()
    engine = None

    try:
        database_path = _validate_database_path(
            arguments.database
        )
        database_url = build_database_url(
            str(database_path)
        )

        engine = create_sqlite_engine(
            database_url
        )
        create_database_schema(engine)

        session_factory = create_session_factory(
            engine
        )
        result = seed_demo_database(
            session_factory
        )

        print("=== SECURE IOC AGENT DEMO SEED ===")
        print(f"Stato: {result.status.value}")
        print(f"Database: {database_path}")
        print(f"Customer ID: {result.customer_id}")
        print(f"Request ID: {result.request_id}")
        print(f"Message ID: {result.message_id}")
        print(
            "Indicator ID: "
            + ", ".join(result.indicator_ids)
        )
        print(f"IPv4: {IPV4_VALUE}")
        print(f"SHA-256: {SHA256_VALUE}")
    except (
        DemoSeedError,
        TypeError,
        ValueError,
    ) as exc:
        print(
            f"Errore: {exc}",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    main()