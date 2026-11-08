"""Relational models for simulated customer security lists."""

from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    String,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from secure_ioc_agent.backend.models import (
    Base,
    Customer,
    IndicatorRecord,
    utc_now,
)


class BlocklistEntry(Base):
    """Indicator blocklist entry associated with one customer."""

    __tablename__ = "blocklist_entries"

    __table_args__ = (
        Index(
            "uq_active_blocklist_customer_indicator",
            "customer_id",
            "indicator_id",
            unique=True,
            sqlite_where=text("active = 1"),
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
    indicator_id: Mapped[str] = mapped_column(
        ForeignKey(
            "indicators.id",
            ondelete="RESTRICT",
        ),
        nullable=False,
        index=True,
    )
    active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )
    source_request_id: Mapped[str] = mapped_column(
        ForeignKey(
            "validation_requests.id",
            ondelete="RESTRICT",
        ),
        nullable=False,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        nullable=False,
        default=utc_now,
    )
    deactivated_at: Mapped[datetime | None] = mapped_column(
        nullable=True,
        default=None,
    )

    customer: Mapped[Customer] = relationship()
    indicator: Mapped[IndicatorRecord] = relationship()


class ExceptionEntry(Base):
    """Customer-specific exception for one validated indicator."""

    __tablename__ = "exception_entries"

    __table_args__ = (
        Index(
            "uq_active_exception_customer_indicator",
            "customer_id",
            "indicator_id",
            unique=True,
            sqlite_where=text("active = 1"),
        ),
        CheckConstraint(
            "length(trim(reason)) > 0",
            name="ck_exception_entries_reason_not_blank",
        ),
        CheckConstraint(
            "valid_until IS NULL OR valid_until > valid_from",
            name="ck_exception_entries_valid_interval",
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
    indicator_id: Mapped[str] = mapped_column(
        ForeignKey(
            "indicators.id",
            ondelete="RESTRICT",
        ),
        nullable=False,
        index=True,
    )
    reason: Mapped[str] = mapped_column(
        String(500),
        nullable=False,
    )
    valid_from: Mapped[datetime] = mapped_column(
        nullable=False,
        default=utc_now,
    )
    valid_until: Mapped[datetime | None] = mapped_column(
        nullable=True,
        default=None,
    )
    active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )
    source_request_id: Mapped[str] = mapped_column(
        ForeignKey(
            "validation_requests.id",
            ondelete="RESTRICT",
        ),
        nullable=False,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        nullable=False,
        default=utc_now,
    )
    deactivated_at: Mapped[datetime | None] = mapped_column(
        nullable=True,
        default=None,
    )

    customer: Mapped[Customer] = relationship()
    indicator: Mapped[IndicatorRecord] = relationship()