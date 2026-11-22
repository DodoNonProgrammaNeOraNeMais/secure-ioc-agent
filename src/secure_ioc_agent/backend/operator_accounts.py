"""Relational models for console accounts and server-side sessions.

These tables live in a separate authentication database: the analyst
console can then open the IOC database strictly read-only while logins
and sessions are still recorded.

Columns added after the first release are created at start-up by
``create_auth_schema`` on databases that do not have them yet, so an
existing database keeps all of its accounts and sessions.
"""

from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Engine,
    Enum,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    inspect,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from secure_ioc_agent.backend.models import utc_now


class AuthBase(DeclarativeBase):
    """Base class for the authentication database models."""


class AccountRole(StrEnum):
    """Roles that a console account can hold."""

    ANALYST = "ANALYST"
    OPERATOR = "OPERATOR"


# Title shown under the name of the person, for example in the signature
# of the request emails.
ROLE_TITLES: dict[AccountRole, str] = {
    AccountRole.ANALYST: "Analista SOC",
    AccountRole.OPERATOR: "Operatore SOC",
}
MAX_DISPLAY_NAME_LENGTH = 60


class ConsoleKind(StrEnum):
    """The separate web consoles.

    SIMULATOR is the demonstration tool outside the system, started only
    with --demo (see secure_ioc_agent.demo).
    """

    ANALYST = "ANALYST"
    OPERATOR = "OPERATOR"
    SIMULATOR = "SIMULATOR"


class SessionEndReason(StrEnum):
    """Why a server-side session stopped being valid."""

    LOGOUT = "LOGOUT"
    IDLE_TIMEOUT = "IDLE_TIMEOUT"
    ABSOLUTE_TIMEOUT = "ABSOLUTE_TIMEOUT"
    ACCOUNT_UNAVAILABLE = "ACCOUNT_UNAVAILABLE"
    REPLACED = "REPLACED"


class OperatorAccount(AuthBase):
    """Local account of an analyst or of an operator."""

    __tablename__ = "operator_accounts"

    __table_args__ = (
        CheckConstraint(
            "length(password_hash) = 32",
            name="ck_operator_accounts_hash_length",
        ),
        CheckConstraint(
            "length(password_salt) = 16",
            name="ck_operator_accounts_salt_length",
        ),
        CheckConstraint(
            "failed_attempts >= 0",
            name="ck_operator_accounts_failed_attempts",
        ),
    )

    user_id: Mapped[str] = mapped_column(
        String(20),
        primary_key=True,
    )
    role: Mapped[AccountRole] = mapped_column(
        Enum(
            AccountRole,
            native_enum=False,
            validate_strings=True,
            name="account_role",
        ),
        nullable=False,
    )
    password_hash: Mapped[bytes] = mapped_column(
        LargeBinary(32),
        nullable=False,
    )
    password_salt: Mapped[bytes] = mapped_column(
        LargeBinary(16),
        nullable=False,
    )
    hash_parameters: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )
    active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )
    failed_attempts: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
    )
    locked_until: Mapped[datetime | None] = mapped_column(
        nullable=True,
        default=None,
    )
    created_at: Mapped[datetime] = mapped_column(
        nullable=False,
        default=utc_now,
    )
    last_login_at: Mapped[datetime | None] = mapped_column(
        nullable=True,
        default=None,
    )
    # Name and surname of the person. Accounts created before the column
    # existed have none and are shown by their identifier.
    display_name: Mapped[str | None] = mapped_column(
        String(MAX_DISPLAY_NAME_LENGTH),
        nullable=True,
        default=None,
    )


class ConsoleSession(AuthBase):
    """Server-side session; only the SHA-256 of the token is stored."""

    __tablename__ = "console_sessions"

    __table_args__ = (
        CheckConstraint(
            "length(token_hash) = 64",
            name="ck_console_sessions_token_hash_length",
        ),
        CheckConstraint(
            "expires_at > created_at",
            name="ck_console_sessions_valid_interval",
        ),
    )

    token_hash: Mapped[str] = mapped_column(
        String(64),
        primary_key=True,
    )
    user_id: Mapped[str] = mapped_column(
        ForeignKey(
            "operator_accounts.user_id",
            ondelete="RESTRICT",
        ),
        nullable=False,
        index=True,
    )
    console: Mapped[ConsoleKind] = mapped_column(
        Enum(
            ConsoleKind,
            native_enum=False,
            validate_strings=True,
            name="console_kind",
        ),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        nullable=False,
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(
        nullable=False,
    )
    ended_at: Mapped[datetime | None] = mapped_column(
        nullable=True,
        default=None,
    )
    end_reason: Mapped[SessionEndReason | None] = mapped_column(
        Enum(
            SessionEndReason,
            native_enum=False,
            validate_strings=True,
            name="session_end_reason",
        ),
        nullable=True,
        default=None,
    )


# Columns added to existing tables after the first release: name and the
# SQL type used when an older database gains them. Only nullable columns,
# so that no existing row needs a value.
_ADDED_COLUMNS: tuple[tuple[str, str, str], ...] = (
    (
        OperatorAccount.__tablename__,
        "display_name",
        f"VARCHAR({MAX_DISPLAY_NAME_LENGTH})",
    ),
)


def create_auth_schema(engine: Engine) -> None:
    """Create the authentication tables and add the newer columns.

    Missing tables are created by SQLAlchemy; missing columns of tables
    that already exist are added with ALTER TABLE. Running it again on a
    complete database changes nothing.
    """
    AuthBase.metadata.create_all(engine)

    with engine.begin() as connection:
        inspector = inspect(connection)

        for table, column, sql_type in _ADDED_COLUMNS:
            existing = {item["name"] for item in inspector.get_columns(table)}

            if column not in existing:
                # Fixed identifiers from the tuple above, never input.
                connection.execute(
                    text(f"ALTER TABLE {table} ADD COLUMN {column} {sql_type}")
                )
