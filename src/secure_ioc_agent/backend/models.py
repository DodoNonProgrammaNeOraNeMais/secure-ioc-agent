"""Relational models for the secure IOC decision workflow."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Self

from sqlalchemy import (
    CheckConstraint,
    Enum,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType


def utc_now() -> datetime:
    """Return the current UTC timestamp."""
    return datetime.now(UTC)


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy models."""


class CustomerStatus(StrEnum):
    """Supported customer states."""

    ACTIVE = "ACTIVE"
    INACTIVE = "INACTIVE"


class ValidationRequestStatus(StrEnum):
    """Supported validation-request states."""

    CREATED = "CREATED"
    SENT = "SENT"
    AWAITING_RESPONSE = "AWAITING_RESPONSE"
    CLOSED = "CLOSED"


class ProposedAction(StrEnum):
    """Actions proposed by the security company for an IOC."""

    BLOCK = "BLOCK"
    REVIEW = "REVIEW"


class Customer(Base):
    """Synthetic customer managed by the security company."""

    __tablename__ = "customers"

    __table_args__ = (
        CheckConstraint(
            "length(trim(name)) > 0",
            name="ck_customers_name_not_blank",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(20),
        primary_key=True,
    )
    name: Mapped[str] = mapped_column(
        String(200),
        nullable=False,
    )
    status: Mapped[CustomerStatus] = mapped_column(
        Enum(
            CustomerStatus,
            native_enum=False,
            validate_strings=True,
            name="customer_status",
        ),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        nullable=False,
        default=utc_now,
    )

    validation_requests: Mapped[list["ValidationRequest"]] = relationship(
        back_populates="customer",
        passive_deletes="all",
    )


class ValidationRequest(Base):
    """Request containing IOC decisions requested from a customer."""

    __tablename__ = "validation_requests"

    id: Mapped[str] = mapped_column(
        String(20),
        primary_key=True,
    )
    customer_id: Mapped[str] = mapped_column(
        ForeignKey(
            "customers.id",
            ondelete="RESTRICT",
        ),
        nullable=False,
        index=True,
    )
    status: Mapped[ValidationRequestStatus] = mapped_column(
        Enum(
            ValidationRequestStatus,
            native_enum=False,
            validate_strings=True,
            name="validation_request_status",
        ),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        nullable=False,
        default=utc_now,
    )
    sent_at: Mapped[datetime | None] = mapped_column(
        nullable=True,
        default=None,
    )
    version: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=1,
    )

    customer: Mapped[Customer] = relationship(
        back_populates="validation_requests",
    )
    indicator_links: Mapped[list["RequestIndicator"]] = relationship(
        back_populates="validation_request",
        passive_deletes="all",
    )


class IndicatorRecord(Base):
    """Persisted representation of a validated and normalized IOC."""

    __tablename__ = "indicators"

    __table_args__ = (
        UniqueConstraint(
            "indicator_type",
            "normalized_value",
            name="uq_indicators_type_normalized_value",
        ),
        CheckConstraint(
            "length(trim(normalized_value)) > 0",
            name="ck_indicators_normalized_value_not_blank",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(20),
        primary_key=True,
    )
    indicator_type: Mapped[IndicatorType] = mapped_column(
        Enum(
            IndicatorType,
            native_enum=False,
            validate_strings=True,
            name="indicator_type",
        ),
        nullable=False,
    )
    normalized_value: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        nullable=False,
        default=utc_now,
    )

    request_links: Mapped[list["RequestIndicator"]] = relationship(
        back_populates="indicator",
        passive_deletes="all",
    )

    @classmethod
    def from_indicator(
        cls,
        record_id: str,
        indicator: Indicator,
    ) -> Self:
        """Create a database record from an already validated indicator."""
        return cls(
            id=record_id,
            indicator_type=indicator.indicator_type,
            normalized_value=indicator.value,
        )

    def to_indicator(self) -> Indicator:
        """Return the validated domain representation of this record."""
        return Indicator(
            indicator_type=self.indicator_type,
            value=self.normalized_value,
        )


class RequestIndicator(Base):
    """Association between a validation request and a proposed IOC."""

    __tablename__ = "request_indicators"

    request_id: Mapped[str] = mapped_column(
        ForeignKey(
            "validation_requests.id",
            ondelete="RESTRICT",
        ),
        primary_key=True,
    )
    indicator_id: Mapped[str] = mapped_column(
        ForeignKey(
            "indicators.id",
            ondelete="RESTRICT",
        ),
        primary_key=True,
    )
    proposed_action: Mapped[ProposedAction] = mapped_column(
        Enum(
            ProposedAction,
            native_enum=False,
            validate_strings=True,
            name="proposed_action",
        ),
        nullable=False,
    )

    validation_request: Mapped[ValidationRequest] = relationship(
        back_populates="indicator_links",
    )
    indicator: Mapped[IndicatorRecord] = relationship(
        back_populates="request_links",
    )