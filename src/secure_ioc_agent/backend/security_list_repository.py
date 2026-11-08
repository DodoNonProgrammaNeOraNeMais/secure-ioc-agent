"""Read operations for simulated customer security lists."""

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from secure_ioc_agent.backend.models import Customer
from secure_ioc_agent.backend.security_lists import (
    BlocklistEntry,
    ExceptionEntry,
)
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType


@dataclass(frozen=True, slots=True)
class BlocklistEntryDetails:
    """Immutable blocklist entry exposed outside persistence."""

    entry_id: str
    customer_id: str
    indicator_id: str
    indicator_type: IndicatorType
    normalized_value: str
    source_request_id: str
    created_at: datetime

    def to_indicator(self) -> Indicator:
        """Return the validated domain indicator."""
        return Indicator(
            indicator_type=self.indicator_type,
            value=self.normalized_value,
        )


@dataclass(frozen=True, slots=True)
class ExceptionEntryDetails:
    """Immutable exception entry exposed outside persistence."""

    entry_id: str
    customer_id: str
    indicator_id: str
    indicator_type: IndicatorType
    normalized_value: str
    reason: str
    valid_from: datetime
    valid_until: datetime | None
    source_request_id: str

    def to_indicator(self) -> Indicator:
        """Return the validated domain indicator."""
        return Indicator(
            indicator_type=self.indicator_type,
            value=self.normalized_value,
        )


@dataclass(frozen=True, slots=True)
class CustomerSecurityLists:
    """Immutable active security-list state for one customer."""

    customer_id: str
    customer_found: bool
    blocklist_entries: tuple[BlocklistEntryDetails, ...]
    exception_entries: tuple[ExceptionEntryDetails, ...]


def get_customer_security_lists(
    session: Session,
    customer_id: object,
    at_time: datetime,
) -> CustomerSecurityLists:
    """Return active blocklist and exception entries for one customer."""
    validated_customer_id = _validate_customer_id(customer_id)
    normalized_time = _as_utc(at_time)

    customer = session.get(
        Customer,
        validated_customer_id,
    )

    if customer is None:
        return CustomerSecurityLists(
            customer_id=validated_customer_id,
            customer_found=False,
            blocklist_entries=(),
            exception_entries=(),
        )

    blocklist_entries = session.scalars(
        select(BlocklistEntry)
        .where(
            BlocklistEntry.customer_id
            == validated_customer_id,
            BlocklistEntry.active.is_(True),
        )
        .options(
            selectinload(BlocklistEntry.indicator)
        )
        .order_by(BlocklistEntry.id)
    ).all()

    exception_entries = session.scalars(
        select(ExceptionEntry)
        .where(
            ExceptionEntry.customer_id
            == validated_customer_id,
            ExceptionEntry.active.is_(True),
        )
        .options(
            selectinload(ExceptionEntry.indicator)
        )
        .order_by(ExceptionEntry.id)
    ).all()

    valid_exception_entries = tuple(
        entry
        for entry in exception_entries
        if (
            normalized_time >= _as_utc(entry.valid_from)
            and (
                entry.valid_until is None
                or normalized_time
                < _as_utc(entry.valid_until)
            )
        )
    )

    return CustomerSecurityLists(
        customer_id=validated_customer_id,
        customer_found=True,
        blocklist_entries=tuple(
            _to_blocklist_details(entry)
            for entry in blocklist_entries
        ),
        exception_entries=tuple(
            _to_exception_details(entry)
            for entry in valid_exception_entries
        ),
    )


def _to_blocklist_details(
    entry: BlocklistEntry,
) -> BlocklistEntryDetails:
    """Convert one blocklist ORM entry to an immutable DTO."""
    return BlocklistEntryDetails(
        entry_id=entry.id,
        customer_id=entry.customer_id,
        indicator_id=entry.indicator_id,
        indicator_type=entry.indicator.indicator_type,
        normalized_value=entry.indicator.normalized_value,
        source_request_id=entry.source_request_id,
        created_at=_as_utc(entry.created_at),
    )


def _to_exception_details(
    entry: ExceptionEntry,
) -> ExceptionEntryDetails:
    """Convert one exception ORM entry to an immutable DTO."""
    return ExceptionEntryDetails(
        entry_id=entry.id,
        customer_id=entry.customer_id,
        indicator_id=entry.indicator_id,
        indicator_type=entry.indicator.indicator_type,
        normalized_value=entry.indicator.normalized_value,
        reason=entry.reason,
        valid_from=_as_utc(entry.valid_from),
        valid_until=(
            _as_utc(entry.valid_until)
            if entry.valid_until is not None
            else None
        ),
        source_request_id=entry.source_request_id,
    )


def _validate_customer_id(raw_value: object) -> str:
    """Return a non-blank customer ID."""
    if not isinstance(raw_value, str):
        raise TypeError("Customer ID must be a string")

    value = raw_value.strip()

    if not value:
        raise ValueError("Customer ID cannot be blank")

    return value


def _as_utc(value: datetime) -> datetime:
    """Return an aware UTC datetime."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)

    return value.astimezone(UTC)