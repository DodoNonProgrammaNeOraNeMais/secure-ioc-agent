"""Console accounts and credential checks.

Passwords never appear in return values, exceptions or log lines: the
functions below receive them only to compute or compare a hash.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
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

from secure_ioc_agent.backend.account_models import (
    ALLOWED_ROLES,
    AccountError,
    AccountSummary,
    CredentialCheck,
    CredentialOutcome,
    require_aware,
)
from secure_ioc_agent.backend.display_names import (
    normalize_display_name,
    stored_display_name,
)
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
from secure_ioc_agent.backend.session_service import end_account_sessions
from secure_ioc_agent.checks import as_utc
from secure_ioc_agent.mcp_server.input_limits import NEW_IDENTIFIER_PATTERN

MAX_FAILED_ATTEMPTS = 5
LOCK_DURATION = timedelta(minutes=15)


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
        created_at=require_aware(now),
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
            ended_at=require_aware(now),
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
    current_time = require_aware(now)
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
            closed_session_refs = end_account_sessions(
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
