"""Relational models for customers and validation requests."""

from datetime import UTC, datetime
from enum import StrEnum

from sqlalchemy import Enum, ForeignKey, Integer, String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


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


class Customer(Base):
    """Synthetic customer managed by the security company."""

    __tablename__ = "customers"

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
        cascade="all, delete-orphan",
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
