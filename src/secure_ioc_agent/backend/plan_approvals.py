"""Relational model for human approval of decision plans."""

from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    CheckConstraint,
    Enum,
    ForeignKey,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from secure_ioc_agent.backend.decision_plans import DecisionPlan
from secure_ioc_agent.backend.models import Base, utc_now


class PlanApprovalStatus(StrEnum):
    """Supported approval states."""

    GRANTED = "GRANTED"
    DENIED = "DENIED"
    USED = "USED"
    EXPIRED = "EXPIRED"


class PlanApproval(Base):
    """Single-use human decision linked to one immutable plan."""

    __tablename__ = "plan_approvals"

    __table_args__ = (
        UniqueConstraint(
            "plan_id",
            name="uq_plan_approvals_plan_id",
        ),
        CheckConstraint(
            "length(payload_hash) = 64",
            name="ck_plan_approvals_payload_hash_length",
        ),
        CheckConstraint(
            "length(trim(operator_id)) > 0",
            name="ck_plan_approvals_operator_id_not_blank",
        ),
        CheckConstraint(
            "expires_at > created_at",
            name="ck_plan_approvals_valid_interval",
        ),
        CheckConstraint(
            "used_at IS NULL OR used_at >= created_at",
            name="ck_plan_approvals_used_at",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(20),
        primary_key=True,
    )
    plan_id: Mapped[str] = mapped_column(
        ForeignKey(
            "decision_plans.id",
            ondelete="RESTRICT",
        ),
        nullable=False,
        index=True,
    )
    payload_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )
    operator_id: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )
    status: Mapped[PlanApprovalStatus] = mapped_column(
        Enum(
            PlanApprovalStatus,
            native_enum=False,
            validate_strings=True,
            name="plan_approval_status",
        ),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        nullable=False,
        default=utc_now,
    )
    expires_at: Mapped[datetime] = mapped_column(
        nullable=False,
    )
    used_at: Mapped[datetime | None] = mapped_column(
        nullable=True,
        default=None,
    )

    plan: Mapped[DecisionPlan] = relationship()