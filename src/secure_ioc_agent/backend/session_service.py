"""Server-side console sessions.

The database keeps only the SHA-256 of each session token: a copy of
the database does not allow impersonation.
"""

import hashlib
import secrets
from datetime import datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.account_models import (
    ALLOWED_ROLES,
    SessionLookup,
    SessionState,
    require_aware,
)
from secure_ioc_agent.backend.display_names import stored_display_name
from secure_ioc_agent.backend.operator_accounts import (
    ConsoleKind,
    ConsoleSession,
    OperatorAccount,
    SessionEndReason,
)
from secure_ioc_agent.checks import as_utc

SESSION_IDLE_TIMEOUT = timedelta(minutes=15)
SESSION_ABSOLUTE_TIMEOUT = timedelta(hours=8)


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
    current_time = require_aware(now)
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
    current_time = require_aware(now)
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

    stored.ended_at = require_aware(now)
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


def end_account_sessions(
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
