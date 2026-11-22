"""Relational models for the secure IOC decision workflow."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Self

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Enum,
    ForeignKey,
    Integer,
    String,
    Text,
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


class MessageProcessingStatus(StrEnum):
    """Supported processing states for received messages."""

    RECEIVED = "RECEIVED"
    VALIDATING = "VALIDATING"
    PROCESSED = "PROCESSED"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    FAILED = "FAILED"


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
    contacts: Mapped[list["CustomerContact"]] = relationship(
        back_populates="customer",
        passive_deletes="all",
    )


class CustomerContact(Base):
    """Email contact authorized to respond for a customer."""

    __tablename__ = "customer_contacts"

    __table_args__ = (
        UniqueConstraint(
            "customer_id",
            "normalized_email",
            name="uq_customer_contacts_customer_email",
        ),
        CheckConstraint(
            "length(trim(display_email)) > 0",
            name="ck_customer_contacts_display_email_not_blank",
        ),
        CheckConstraint(
            "length(trim(normalized_email)) > 0",
            name="ck_customer_contacts_normalized_email_not_blank",
        ),
        CheckConstraint(
            "valid_until IS NULL OR valid_until > valid_from",
            name="ck_customer_contacts_valid_interval",
        ),
    )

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
    display_email: Mapped[str] = mapped_column(
        String(254),
        nullable=False,
    )
    normalized_email: Mapped[str] = mapped_column(
        String(254),
        nullable=False,
        index=True,
    )
    is_authorized: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )
    valid_from: Mapped[datetime] = mapped_column(
        nullable=False,
        default=utc_now,
    )
    valid_until: Mapped[datetime | None] = mapped_column(
        nullable=True,
        default=None,
    )

    customer: Mapped[Customer] = relationship(
        back_populates="contacts",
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
    received_messages: Mapped[list["ReceivedMessage"]] = relationship(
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


class ReceivedMessage(Base):
    """Immutable source message received from a customer."""

    __tablename__ = "received_messages"

    __table_args__ = (
        UniqueConstraint(
            "source_hash",
            name="uq_received_messages_source_hash",
        ),
        CheckConstraint(
            "length(source_hash) = 64",
            name="ck_received_messages_source_hash_length",
        ),
        CheckConstraint(
            "length(trim(sender)) > 0",
            name="ck_received_messages_sender_not_blank",
        ),
        CheckConstraint(
            "length(trim(subject)) > 0",
            name="ck_received_messages_subject_not_blank",
        ),
        CheckConstraint(
            "length(trim(body_text)) > 0",
            name="ck_received_messages_body_not_blank",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(20),
        primary_key=True,
    )
    request_id: Mapped[str | None] = mapped_column(
        ForeignKey(
            "validation_requests.id",
            ondelete="RESTRICT",
        ),
        nullable=True,
        index=True,
    )
    sender: Mapped[str] = mapped_column(
        String(254),
        nullable=False,
    )
    subject: Mapped[str] = mapped_column(
        String(500),
        nullable=False,
    )
    body_text: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )
    source_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True,
    )
    received_at: Mapped[datetime] = mapped_column(
        nullable=False,
    )
    processing_status: Mapped[MessageProcessingStatus] = mapped_column(
        Enum(
            MessageProcessingStatus,
            native_enum=False,
            validate_strings=True,
            name="message_processing_status",
        ),
        nullable=False,
        default=MessageProcessingStatus.RECEIVED,
    )
    created_at: Mapped[datetime] = mapped_column(
        nullable=False,
        default=utc_now,
    )

    validation_request: Mapped[ValidationRequest | None] = relationship(
        back_populates="received_messages",
    )

class RequestEmail(Base):
    """Email sent to the customer for one validation request.

    Written in the transaction that marks the request SENT, with the
    text of the message as sent. ``sent_by`` is the console account that
    created the request (accounts live in the separate authentication
    database, so it is not a foreign key); ``signer_name`` and
    ``signer_title`` are the signature printed at the end of the text.
    The table was added after the first release: readers that cannot
    create it treat it as absent (``request_emails.load_request_email``).
    """

    __tablename__ = "request_emails"

    __table_args__ = (
        CheckConstraint(
            "length(trim(sender)) > 0",
            name="ck_request_emails_sender_not_blank",
        ),
        CheckConstraint(
            "length(trim(recipient)) > 0",
            name="ck_request_emails_recipient_not_blank",
        ),
        CheckConstraint(
            "length(trim(subject)) > 0",
            name="ck_request_emails_subject_not_blank",
        ),
        CheckConstraint(
            "length(trim(body_text)) > 0",
            name="ck_request_emails_body_not_blank",
        ),
        CheckConstraint(
            "length(trim(signer_name)) > 0",
            name="ck_request_emails_signer_not_blank",
        ),
    )

    request_id: Mapped[str] = mapped_column(
        ForeignKey(
            "validation_requests.id",
            ondelete="RESTRICT",
        ),
        primary_key=True,
    )
    sender: Mapped[str] = mapped_column(
        String(254),
        nullable=False,
    )
    recipient: Mapped[str] = mapped_column(
        String(254),
        nullable=False,
    )
    subject: Mapped[str] = mapped_column(
        String(500),
        nullable=False,
    )
    body_text: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )
    sent_at: Mapped[datetime] = mapped_column(
        nullable=False,
    )
    sent_by: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )
    signer_name: Mapped[str] = mapped_column(
        String(60),
        nullable=False,
    )
    signer_title: Mapped[str] = mapped_column(
        String(40),
        nullable=False,
    )
