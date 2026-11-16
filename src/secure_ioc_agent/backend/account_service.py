"""Console accounts, credential checks and server-side sessions.

Passwords never appear in return values, exceptions or log lines: the
functions below receive them only to compute or compare a hash.
"""

import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.operator_accounts import (
    AccountRole,
    ConsoleKind,
    ConsoleSession,
    OperatorAccount,
    SessionEndReason,
)
from secure_ioc_agent.backend.password_hashing import (
    PasswordRecord,
    burn_verification_time,
    hash_new_password,
    verify_password,
)
from secure_ioc_agent.mcp_server.input_limits import NEW_IDENTIFIER_PATTERN

MAX_FAILED_ATTEMPTS = 5
LOCK_DURATION = timedelta(minutes=15)
SESSION_IDLE_TIMEOUT = timedelta(minutes=15)
SESSION_ABSOLUTE_TIMEOUT = timedelta(hours=8)

ALLOWED_ROLES: dict[ConsoleKind, frozenset[AccountRole]] = {
    ConsoleKind.ANALYST: frozenset(
        {AccountRole.ANALYST, AccountRole.OPERATOR}
    ),
    ConsoleKind.OPERATOR: frozenset({AccountRole.OPERATOR}),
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


@dataclass(frozen=True, slots=True)
class SessionLookup:
    """Outcome of resolving one session token."""

    state: SessionState
    user_id: str | None
    role: AccountRole | None
    session_ref: str | None
    end_reason: SessionEndReason | None


def create_account(
    session: Session,
    user_id: object,
    role: object,
    password: str,
    now: datetime,
) -> AccountSummary:
    """Create one account; an existing identifier is never overwritten."""
    validated_user_id = _require_user_id(user_id)
    validated_role = _require_role(role)

    if session.get(OperatorAccount, validated_user_id) is not None:
        raise AccountError(
            f"Account already exists: {validated_user_id}"
        )

    record = hash_new_password(password)

    account = OperatorAccount(
        user_id=validated_user_id,
        role=validated_role,
        password_hash=record.password_hash,
        password_salt=record.salt,
        hash_parameters=record.parameters,
        active=True,
        failed_attempts=0,
        created_at=_require_aware(now),
    )
    session.add(account)
    session.flush()

    return _to_summary(account)


def disable_account(
    session: Session,
    user_id: object,
    now: datetime,
) -> AccountSummary:
    """Deactivate one account and end all of its sessions."""
    account = _load_account(session, user_id)
    account.active = False

    session.execute(
        update(ConsoleSession)
        .where(
            ConsoleSession.user_id == account.user_id,
            ConsoleSession.ended_at.is_(None),
        )
        .values(
            ended_at=_require_aware(now),
            end_reason=SessionEndReason.ACCOUNT_UNAVAILABLE,
        )
    )
    session.flush()

    return _to_summary(account)


def unlock_account(
    session: Session,
    user_id: object,
) -> AccountSummary:
    """Clear the lock and the failed-attempt counter of one account."""
    account = _load_account(session, user_id)
    account.failed_attempts = 0
    account.locked_until = None
    session.flush()

    return _to_summary(account)


def list_accounts(session: Session) -> list[AccountSummary]:
    """Return every account, ordered by identifier, without hashes."""
    accounts = session.scalars(
        select(OperatorAccount).order_by(OperatorAccount.user_id)
    )

    return [_to_summary(account) for account in accounts]


def check_credentials(
    session: Session,
    user_id: object,
    password: object,
    console: ConsoleKind,
    now: datetime,
    record_login: bool,
) -> CredentialCheck:
    """Verify identifier and password, updating the attempt counters.

    A hash is always computed, also for unknown, disabled or locked
    accounts, so that the response time is similar in every case.
    """
    current_time = _require_aware(now)
    password_text = password if isinstance(password, str) else ""
    account = (
        session.get(OperatorAccount, user_id)
        if isinstance(user_id, str)
        and NEW_IDENTIFIER_PATTERN.fullmatch(user_id) is not None
        else None
    )

    if account is None:
        burn_verification_time(password_text)

        return CredentialCheck(
            outcome=CredentialOutcome.UNKNOWN_USER,
            user_id=None,
            role=None,
            locked_now=False,
        )

    password_matches = verify_password(
        password_text,
        PasswordRecord(
            password_hash=account.password_hash,
            salt=account.password_salt,
            parameters=account.hash_parameters,
        ),
    )

    def result(
        outcome: CredentialOutcome,
        locked_now: bool = False,
    ) -> CredentialCheck:
        return CredentialCheck(
            outcome=outcome,
            user_id=account.user_id,
            role=account.role,
            locked_now=locked_now,
        )

    if account.locked_until is not None:
        if current_time < as_utc(account.locked_until):
            return result(CredentialOutcome.LOCKED)

        account.locked_until = None
        account.failed_attempts = 0
        session.flush()

    if not account.active:
        return result(CredentialOutcome.DISABLED)

    if not password_matches:
        # The counter is incremented in SQL: two concurrent wrong
        # attempts both count.
        session.execute(
            update(OperatorAccount)
            .where(OperatorAccount.user_id == account.user_id)
            .values(
                failed_attempts=OperatorAccount.failed_attempts + 1
            )
        )
        session.refresh(account)

        locked_now = account.failed_attempts >= MAX_FAILED_ATTEMPTS

        if locked_now:
            account.locked_until = current_time + LOCK_DURATION
            _end_account_sessions(session, account.user_id, current_time)

        session.flush()

        return result(
            CredentialOutcome.WRONG_CREDENTIAL,
            locked_now=locked_now,
        )

    if account.role not in ALLOWED_ROLES[console]:
        return result(CredentialOutcome.ROLE_NOT_ALLOWED)

    account.failed_attempts = 0

    if record_login:
        account.last_login_at = current_time

    session.flush()

    return result(CredentialOutcome.SUCCESS)


def open_session(
    session: Session,
    user_id: str,
    console: ConsoleKind,
    now: datetime,
) -> tuple[str, str]:
    """Create a session and return the raw token and its audit reference.

    The raw token goes only into the cookie: the database keeps its
    SHA-256, so a copy of the database does not allow impersonation.
    """
    current_time = _require_aware(now)
    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_session_token(raw_token)

    session.add(
        ConsoleSession(
            token_hash=token_hash,
            user_id=user_id,
            console=console,
            created_at=current_time,
            last_seen_at=current_time,
            expires_at=current_time + SESSION_ABSOLUTE_TIMEOUT,
        )
    )
    session.flush()

    return raw_token, session_reference(token_hash)


def resolve_session(
    session: Session,
    raw_token: object,
    console: ConsoleKind,
    now: datetime,
) -> SessionLookup:
    """Return the state of the session for one token and one console.

    An expired session is closed here; the caller records the audit
    event when the state is EXPIRED or ACCOUNT_UNAVAILABLE.
    """
    current_time = _require_aware(now)
    stored = _load_session(session, raw_token, console)

    if stored is None:
        return SessionLookup(
            state=SessionState.MISSING,
            user_id=None,
            role=None,
            session_ref=None,
            end_reason=None,
        )

    account = session.get(OperatorAccount, stored.user_id)
    role = account.role if account is not None else None

    def lookup(
        state: SessionState,
        end_reason: SessionEndReason | None = None,
    ) -> SessionLookup:
        return SessionLookup(
            state=state,
            user_id=stored.user_id,
            role=role,
            session_ref=session_reference(stored.token_hash),
            end_reason=end_reason,
        )

    if stored.ended_at is not None:
        return lookup(SessionState.ENDED, stored.end_reason)

    def end(
        state: SessionState,
        reason: SessionEndReason,
    ) -> SessionLookup:
        stored.ended_at = current_time
        stored.end_reason = reason
        session.flush()

        return lookup(state, reason)

    if current_time >= as_utc(stored.expires_at):
        return end(
            SessionState.EXPIRED,
            SessionEndReason.ABSOLUTE_TIMEOUT,
        )

    if current_time - as_utc(stored.last_seen_at) >= SESSION_IDLE_TIMEOUT:
        return end(
            SessionState.EXPIRED,
            SessionEndReason.IDLE_TIMEOUT,
        )

    if (
        account is None
        or not account.active
        or account.role not in ALLOWED_ROLES[console]
        or (
            account.locked_until is not None
            and current_time < as_utc(account.locked_until)
        )
    ):
        return end(
            SessionState.ACCOUNT_UNAVAILABLE,
            SessionEndReason.ACCOUNT_UNAVAILABLE,
        )

    stored.last_seen_at = current_time
    session.flush()

    return lookup(SessionState.ACTIVE)


def close_session(
    session: Session,
    raw_token: object,
    console: ConsoleKind,
    now: datetime,
    reason: SessionEndReason,
) -> SessionLookup | None:
    """End one open session; return None when there is nothing to end."""
    stored = _load_session(session, raw_token, console)

    if stored is None or stored.ended_at is not None:
        return None

    stored.ended_at = _require_aware(now)
    stored.end_reason = reason
    session.flush()

    account = session.get(OperatorAccount, stored.user_id)

    return SessionLookup(
        state=SessionState.ENDED,
        user_id=stored.user_id,
        role=account.role if account is not None else None,
        session_ref=session_reference(stored.token_hash),
        end_reason=reason,
    )


def hash_session_token(raw_token: str) -> str:
    """Return the SHA-256 under which a session token is stored."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def session_reference(token_hash: str) -> str:
    """Return a short, non-reversible session label for audit events."""
    return token_hash[:12]


def as_utc(value: datetime) -> datetime:
    """Interpret SQLite naive datetimes as stored UTC values."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)

    return value.astimezone(UTC)


def _load_session(
    session: Session,
    raw_token: object,
    console: ConsoleKind,
) -> ConsoleSession | None:
    """Load the session of one token, only for the console that issued it."""
    if (
        not isinstance(raw_token, str)
        or not raw_token
        or len(raw_token) > 128
    ):
        return None

    stored = session.get(ConsoleSession, hash_session_token(raw_token))

    if stored is None or stored.console is not console:
        return None

    return stored


def _end_account_sessions(
    session: Session,
    user_id: str,
    now: datetime,
) -> None:
    """End every open session of one account."""
    session.execute(
        update(ConsoleSession)
        .where(
            ConsoleSession.user_id == user_id,
            ConsoleSession.ended_at.is_(None),
        )
        .values(
            ended_at=now,
            end_reason=SessionEndReason.ACCOUNT_UNAVAILABLE,
        )
    )


def _load_account(
    session: Session,
    user_id: object,
) -> OperatorAccount:
    """Load one existing account by identifier."""
    validated_user_id = _require_user_id(user_id)
    account = session.get(OperatorAccount, validated_user_id)

    if account is None:
        raise AccountError(
            f"Account does not exist: {validated_user_id}"
        )

    return account


def _require_user_id(raw_value: object) -> str:
    """Return an identifier in the same format as the other record IDs."""
    if (
        not isinstance(raw_value, str)
        or NEW_IDENTIFIER_PATTERN.fullmatch(raw_value) is None
    ):
        raise AccountError(
            "User ID must use uppercase letters, digits and hyphens, "
            "at most 20 characters"
        )

    return raw_value


def _require_role(raw_value: object) -> AccountRole:
    """Return a supported role."""
    if not isinstance(raw_value, str):
        raise AccountError("Role must be ANALYST or OPERATOR")

    try:
        return AccountRole(raw_value)
    except ValueError as exc:
        raise AccountError(
            "Role must be ANALYST or OPERATOR"
        ) from exc


def _require_aware(value: datetime) -> datetime:
    """Return an aware UTC timestamp."""
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise AccountError(
            "Timestamp must include timezone information"
        )

    return value.astimezone(UTC)


def _to_summary(account: OperatorAccount) -> AccountSummary:
    """Convert one account to its displayable form."""
    return AccountSummary(
        user_id=account.user_id,
        role=account.role,
        active=account.active,
        failed_attempts=account.failed_attempts,
        locked_until=(
            as_utc(account.locked_until)
            if account.locked_until is not None
            else None
        ),
        created_at=as_utc(account.created_at),
        last_login_at=(
            as_utc(account.last_login_at)
            if account.last_login_at is not None
            else None
        ),
    )
