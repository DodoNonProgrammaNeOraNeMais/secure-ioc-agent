"""Shared types and checks of console accounts and sessions."""

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from secure_ioc_agent.backend.operator_accounts import (
    AccountRole,
    ConsoleKind,
    SessionEndReason,
)

ALLOWED_ROLES: dict[ConsoleKind, frozenset[AccountRole]] = {
    ConsoleKind.ANALYST: frozenset(
        {AccountRole.ANALYST, AccountRole.OPERATOR}
    ),
    ConsoleKind.OPERATOR: frozenset({AccountRole.OPERATOR}),
    # Same roles as the analyst console.
    ConsoleKind.SIMULATOR: frozenset(
        {AccountRole.ANALYST, AccountRole.OPERATOR}
    ),
}


class AccountError(ValueError):
    """Raised when an account operation cannot be completed."""


class CredentialOutcome(StrEnum):
    """Result of one credential check; never shown to the user as is."""

    SUCCESS = "SUCCESS"
    UNKNOWN_USER = "UNKNOWN_USER"
    WRONG_CREDENTIAL = "WRONG_CREDENTIAL"
    DISABLED = "DISABLED"
    LOCKED = "LOCKED"
    ROLE_NOT_ALLOWED = "ROLE_NOT_ALLOWED"


class SessionState(StrEnum):
    """Result of resolving a session token."""

    ACTIVE = "ACTIVE"
    MISSING = "MISSING"
    ENDED = "ENDED"
    EXPIRED = "EXPIRED"
    ACCOUNT_UNAVAILABLE = "ACCOUNT_UNAVAILABLE"


@dataclass(frozen=True, slots=True)
class AccountSummary:
    """Account data that can be displayed; no hash, no salt."""

    user_id: str
    role: AccountRole
    active: bool
    failed_attempts: int
    locked_until: datetime | None
    created_at: datetime
    last_login_at: datetime | None
    display_name: str | None = None


@dataclass(frozen=True, slots=True)
class CredentialCheck:
    """Outcome of a credential check.

    user_id is set only when the account exists: text typed for an
    unknown identifier is never propagated to logs or audit.
    """

    outcome: CredentialOutcome
    user_id: str | None
    role: AccountRole | None
    locked_now: bool
    # Audit references of the sessions that the lock has just closed.
    closed_session_refs: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class SessionLookup:
    """Outcome of resolving one session token."""

    state: SessionState
    user_id: str | None
    role: AccountRole | None
    session_ref: str | None
    end_reason: SessionEndReason | None
    display_name: str | None = None


def require_aware(value: datetime) -> datetime:
    """Return an aware UTC timestamp."""
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise AccountError(
            "Timestamp must include timezone information"
        )

    return value.astimezone(UTC)
