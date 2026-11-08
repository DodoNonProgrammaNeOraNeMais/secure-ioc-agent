"""Relational model for immutable decision plans."""

from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    CheckConstraint,
    Enum,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from secure_ioc_agent.backend.models import (
    Base,
    ReceivedMessage,
    ValidationRequest,
    utc_now,
)


class DecisionPlanStatus(StrEnum):
    """Supported decision-plan states."""

    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    APPLIED = "APPLIED"
    EXPIRED = "EXPIRED"
    FAILED = "FAILED"


class DecisionPlan(Base):
    """Immutable plan prepared for explicit human approval."""

    __tablename__ = "decision_plans"

    __table_args__ = (
        CheckConstraint(
            "length(payload_hash) = 64",
            name="ck_decision_plans_payload_hash_length",
        ),
        CheckConstraint(
            "length(trim(payload_json)) > 0",
            name="ck_decision_plans_payload_not_blank",
        ),
        CheckConstraint(
            "operation_count > 0",
            name="ck_decision_plans_operation_count_positive",
        ),
        CheckConstraint(
            "request_version > 0",
            name="ck_decision_plans_request_version_positive",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(20),
        primary_key=True,
    )
    request_id: Mapped[str] = mapped_column(
        ForeignKey(
            "validation_requests.id",
            ondelete="RESTRICT",
        ),
        nullable=False,
        index=True,
    )
    message_id: Mapped[str] = mapped_column(
        ForeignKey(
            "received_messages.id",
            ondelete="RESTRICT",
        ),
        nullable=False,
        index=True,
    )
    customer_id: Mapped[str] = mapped_column(
        ForeignKey(
            "customers.id",
            ondelete="RESTRICT",
        ),
        nullable=False,
        index=True,
    )
    request_version: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )
    operation_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )
    payload_json: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )
    payload_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True,
    )
    status: Mapped[DecisionPlanStatus] = mapped_column(
        Enum(
            DecisionPlanStatus,
            native_enum=False,
            validate_strings=True,
            name="decision_plan_status",
        ),
        nullable=False,
        default=DecisionPlanStatus.AWAITING_APPROVAL,
    )
    created_at: Mapped[datetime] = mapped_column(
        nullable=False,
        default=utc_now,
    )
    approved_at: Mapped[datetime | None] = mapped_column(
        nullable=True,
        default=None,
    )
    applied_at: Mapped[datetime | None] = mapped_column(
        nullable=True,
        default=None,
    )

    validation_request: Mapped[ValidationRequest] = relationship()
    received_message: Mapped[ReceivedMessage] = relationship()
