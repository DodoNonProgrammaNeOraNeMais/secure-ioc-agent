"""Console accounts, credential checks and server-side sessions.

Passwords never appear in return values, exceptions or log lines: the
functions below receive them only to compute or compare a hash.
"""

import hashlib
import secrets
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, cast

from sqlalchemy import (
    ColumnElement,
    CursorResult,
    and_,
    case,
    or_,
    select,
    update,
)
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.operator_accounts import (
    MAX_DISPLAY_NAME_LENGTH,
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
MIN_DISPLAY_NAME_LENGTH = 2
# Visible letters required in a name, fillers and marks excluded.
MIN_DISPLAY_NAME_LETTERS = 2
# Combining marks allowed on one letter: enough for Vietnamese (a letter
# with two accents), not for a pile of marks that covers nearby text.
MAX_COMBINING_MARKS_PER_LETTER = 2
_DISPLAY_NAME_MESSAGE = (
    f"Display name must be {MIN_DISPLAY_NAME_LENGTH} to "
    f"{MAX_DISPLAY_NAME_LENGTH} printable characters on one line, "
    f"with at least {MIN_DISPLAY_NAME_LETTERS} visible letters"
)
# Characters that Python counts as printable (several as letters) but
# that show nothing: Hangul fillers, the blank braille pattern and the
# combining grapheme joiner. Zero-width and joiner characters are listed
# too, although isprintable already refuses them (format characters).
_INVISIBLE_NAME_CHARACTERS = frozenset(
    {
        "\u115f",  # HANGUL CHOSEONG FILLER
        "\u1160",  # HANGUL JUNGSEONG FILLER
        "\u3164",  # HANGUL FILLER
        "\uffa0",  # HALFWIDTH HANGUL FILLER
        "\u2800",  # BRAILLE PATTERN BLANK
        "\u034f",  # COMBINING GRAPHEME JOINER
        "\u180e",  # MONGOLIAN VOWEL SEPARATOR
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER
        "\u200d",  # ZERO WIDTH JOINER
        "\u2060",  # WORD JOINER
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE
    }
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


def normalize_display_name(raw_value: object) -> str:
    """Return the name and surname of a person, on one printable line.

    Surrounding spaces are removed and inner runs of spaces become one.
    Control, formatting and bidirectional characters (line breaks, tabs,
    zero-width spaces, direction overrides) are refused: ``isprintable``
    is false for all of them. Fillers that print as nothing are refused
    too, at least two visible letters are required, and each letter may
    carry at most two combining marks (accents written as separate
    characters), so names such as "Niccolò" or "Ćosić" stay valid.
    """
    if not isinstance(raw_value, str):
        raise AccountError(_DISPLAY_NAME_MESSAGE)

    # Split on the plain space only: tabs and line breaks stay in the
    # text and are refused below.
    name = " ".join(part for part in raw_value.split(" ") if part)

    if (
        not MIN_DISPLAY_NAME_LENGTH <= len(name) <= MAX_DISPLAY_NAME_LENGTH
        or not name.isprintable()
        or any(character in _INVISIBLE_NAME_CHARACTERS for character in name)
        or not _combining_marks_are_bounded(name)
        or sum(1 for character in name if character.isalpha())
        < MIN_DISPLAY_NAME_LETTERS
    ):
        raise AccountError(_DISPLAY_NAME_MESSAGE)

    return name


def stored_display_name(raw_value: object) -> str | None:
    """Return a name read from auth.db only if it is still valid.

    The column can be written without manage_accounts (for example with
    a SQLite client): a value that normalize_display_name refuses is
    treated as no name, so the consoles fall back to the account ID.
    """
    if raw_value is None:
        return None

    try:
        return normalize_display_name(raw_value)
    except AccountError:
        return None


def _combining_marks_are_bounded(name: str) -> bool:
    """Return whether every mark follows a letter, at most two in a row."""
    consecutive = 0
    previous_is_letter = False

    for character in name:
        if unicodedata.category(character).startswith("M"):
            consecutive += 1

            if (
                not previous_is_letter
                or consecutive > MAX_COMBINING_MARKS_PER_LETTER
            ):
                return False
        else:
            consecutive = 0
            previous_is_letter = character.isalpha()

    return True


def create_account(
    session: Session,
    user_id: object,
    role: object,
    password: str,
    now: datetime,
    display_name: object = None,
) -> AccountSummary:
    """Create one account; an existing identifier is never overwritten.

    ``display_name`` is required by manage_accounts for every new
    account; None is kept for programmatic callers and tests.
    """
    validated_user_id = _require_user_id(user_id)
    validated_role = _require_role(role)
    validated_name = (
        normalize_display_name(display_name)
        if display_name is not None
        else None
    )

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
        display_name=validated_name,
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

    The attempt is reserved before the password is compared with the
    stored hash: one conditional UPDATE takes one of the five slots of
    the lock window and is committed at once. Requests that overlap in
    time therefore cannot evaluate more than five passwords, however
    they interleave. When no slot is left the account is treated as
    locked and the real hash is never computed.

    The session must have no pending change when this function is
    called, because the reservation is committed here. The changes made
    after the comparison are only flushed: the caller commits them
    together with its audit events.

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

    def result(
        outcome: CredentialOutcome,
        locked_now: bool = False,
        closed_session_refs: tuple[str, ...] = (),
    ) -> CredentialCheck:
        return CredentialCheck(
            outcome=outcome,
            user_id=account.user_id,
            role=account.role,
            locked_now=locked_now,
            closed_session_refs=closed_session_refs,
        )

    # Read-only shortcuts: an account already locked or disabled needs
    # no write. The reservation below remains the authoritative check.
    if (
        account.locked_until is not None
        and current_time < as_utc(account.locked_until)
    ):
        burn_verification_time(password_text)

        return result(CredentialOutcome.LOCKED)

    if not account.active:
        burn_verification_time(password_text)

        return result(CredentialOutcome.DISABLED)

    reservation = _reserve_attempt(session, account, current_time)

    if reservation is None:
        burn_verification_time(password_text)

        return result(CredentialOutcome.LOCKED)

    password_matches = verify_password(
        password_text,
        PasswordRecord(
            password_hash=account.password_hash,
            salt=account.password_salt,
            parameters=account.hash_parameters,
        ),
    )

    if not password_matches:
        # The slot stays taken. The attempt that took the last slot has
        # already locked the account in its reservation.
        closed_session_refs: tuple[str, ...] = ()

        if reservation.took_last_slot:
            closed_session_refs = _end_account_sessions(
                session,
                account.user_id,
                current_time,
            )
            session.flush()

        return result(
            CredentialOutcome.WRONG_CREDENTIAL,
            locked_now=reservation.took_last_slot,
            closed_session_refs=closed_session_refs,
        )

    if account.role not in ALLOWED_ROLES[console]:
        # As before the reservation existed, a correct password on the
        # wrong console is not counted as a failed attempt.
        _release_attempt(session, account.user_id, reservation)

        return result(CredentialOutcome.ROLE_NOT_ALLOWED)

    if not _complete_successful_attempt(
        session,
        account.user_id,
        reservation,
        last_login_at=current_time if record_login else None,
    ):
        # Other attempts locked the account while this password was
        # being verified: a locked account never logs in.
        return result(CredentialOutcome.LOCKED)

    session.refresh(account)

    return result(CredentialOutcome.SUCCESS)


@dataclass(frozen=True, slots=True)
class _AttemptReservation:
    """One slot of the lock window, taken before the hash is computed."""

    took_last_slot: bool
    lock_set: datetime | None


def _reserve_attempt(
    session: Session,
    account: OperatorAccount,
    current_time: datetime,
) -> _AttemptReservation | None:
    """Take one attempt slot atomically; None when none is available.

    A single UPDATE both checks and increments the counter, so two
    overlapping requests cannot take the same slot. The attempt that
    takes the last slot also sets the lock in the same statement: the
    committed state never has a full counter without a lock, even if
    the request is interrupted before the password is compared. A lock
    that has expired is cleared here and the counter starts again.
    """
    lock_expired = and_(
        OperatorAccount.locked_until.is_not(None),
        OperatorAccount.locked_until <= current_time,
    )
    new_count = case(
        (lock_expired, 1),
        else_=OperatorAccount.failed_attempts + 1,
    )
    update_result = cast(
        CursorResult[Any],
        session.execute(
            update(OperatorAccount)
            .where(
                OperatorAccount.user_id == account.user_id,
                OperatorAccount.active.is_(True),
                or_(
                    lock_expired,
                    and_(
                        OperatorAccount.locked_until.is_(None),
                        OperatorAccount.failed_attempts
                        < MAX_FAILED_ATTEMPTS,
                    ),
                ),
            )
            .values(
                failed_attempts=new_count,
                locked_until=case(
                    (
                        new_count >= MAX_FAILED_ATTEMPTS,
                        current_time + LOCK_DURATION,
                    ),
                    else_=None,
                ),
            )
            .execution_options(synchronize_session=False)
        ),
    )

    if update_result.rowcount != 1:
        session.rollback()

        return None

    session.refresh(account)
    reservation = _AttemptReservation(
        took_last_slot=account.failed_attempts >= MAX_FAILED_ATTEMPTS,
        lock_set=account.locked_until,
    )
    session.commit()

    return reservation


def _own_lock_or_no_lock(
    reservation: _AttemptReservation,
) -> ColumnElement[bool]:
    """Match the account only if no other attempt has locked it."""
    if reservation.took_last_slot and reservation.lock_set is not None:
        return OperatorAccount.locked_until == reservation.lock_set

    return OperatorAccount.locked_until.is_(None)


def _complete_successful_attempt(
    session: Session,
    user_id: str,
    reservation: _AttemptReservation,
    last_login_at: datetime | None,
) -> bool:
    """Clear the counter after a correct password, unless locked."""
    values: dict[str, object] = {
        "failed_attempts": 0,
        "locked_until": None,
    }

    if last_login_at is not None:
        values["last_login_at"] = last_login_at

    update_result = cast(
        CursorResult[Any],
        session.execute(
            update(OperatorAccount)
            .where(
                OperatorAccount.user_id == user_id,
                OperatorAccount.active.is_(True),
                _own_lock_or_no_lock(reservation),
            )
            .values(**values)
            .execution_options(synchronize_session=False)
        ),
    )

    return update_result.rowcount == 1


def _release_attempt(
    session: Session,
    user_id: str,
    reservation: _AttemptReservation,
) -> None:
    """Give back the slot of an attempt that must not be counted."""
    values: dict[str, object] = {
        "failed_attempts": OperatorAccount.failed_attempts - 1,
    }

    if reservation.took_last_slot:
        values["locked_until"] = None

    session.execute(
        update(OperatorAccount)
        .where(
            OperatorAccount.user_id == user_id,
            OperatorAccount.failed_attempts > 0,
            _own_lock_or_no_lock(reservation),
        )
        .values(**values)
        .execution_options(synchronize_session=False)
    )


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
    # Validated again on every read: the name ends up in the badge and in
    # the signature of the emails.
    display_name = (
        stored_display_name(account.display_name)
        if account is not None
        else None
    )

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
            display_name=display_name,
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
) -> tuple[str, ...]:
    """End every open session of one account; return their references."""
    token_hashes = session.scalars(
        select(ConsoleSession.token_hash)
        .where(
            ConsoleSession.user_id == user_id,
            ConsoleSession.ended_at.is_(None),
        )
        .order_by(ConsoleSession.created_at, ConsoleSession.token_hash)
    ).all()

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

    return tuple(
        session_reference(token_hash) for token_hash in token_hashes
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
        display_name=stored_display_name(account.display_name),
    )
