"""Login, session lookup and logout for one console, with audit events.

Each operation writes its audit event before committing: when the audit
file cannot be written the database change is rolled back and the
request fails, so no login happens without a trace.
"""

import hashlib
import hmac
import secrets
from dataclasses import dataclass

from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.audit.console_audit import ConsoleAuditLog
from secure_ioc_agent.audit.models import AuditEventType, JsonValue
from secure_ioc_agent.backend.account_models import (
    CredentialCheck,
    CredentialOutcome,
    SessionState,
)
from secure_ioc_agent.backend.account_service import (
    LOCK_DURATION,
    check_credentials,
)
from secure_ioc_agent.backend.operator_accounts import (
    AccountRole,
    ConsoleKind,
    SessionEndReason,
)
from secure_ioc_agent.backend.session_service import (
    close_session,
    open_session,
    resolve_session,
)
from secure_ioc_agent.mcp_server.clock import Clock, read_clock

MAX_TOKEN_LENGTH = 128


@dataclass(frozen=True, slots=True)
class SessionContext:
    """Authenticated user of the current request."""

    user_id: str
    role: AccountRole
    csrf_token: str
    session_ref: str
    # Name and surname of the person; None for accounts created before
    # names existed.
    display_name: str | None = None


def tokens_match(
    expected: str,
    received: object,
) -> bool:
    """Compare two tokens in constant time."""
    if not isinstance(received, str) or not received:
        return False

    return hmac.compare_digest(
        expected.encode("utf-8"),
        received.encode("utf-8"),
    )


def session_csrf_token(
    kind: ConsoleKind,
    raw_session_token: str,
) -> str:
    """Derive the anti-CSRF token bound to one session.

    The token is an HMAC keyed by the session token, which only the
    HttpOnly cookie carries: another site cannot read it or compute it.
    """
    return hmac.new(
        raw_session_token.encode("utf-8"),
        f"csrf:{kind.value}".encode(),
        hashlib.sha256,
    ).hexdigest()


class LoginCsrf:
    """Anti-CSRF tokens for the login form, before a session exists."""

    def __init__(self, kind: ConsoleKind) -> None:
        self._kind = kind
        # Per-process secret: a cookie planted by another local site
        # is useless without the token printed in the form.
        self._secret = secrets.token_bytes(32)

    @staticmethod
    def new_cookie_value() -> str:
        """Return a fresh random value for the pre-login cookie."""
        return secrets.token_urlsafe(32)

    @staticmethod
    def is_well_formed(cookie_value: object) -> bool:
        """Return whether a pre-login cookie has the expected shape."""
        return (
            isinstance(cookie_value, str)
            and 0 < len(cookie_value) <= MAX_TOKEN_LENGTH
            and cookie_value.isascii()
        )

    def token_for(self, cookie_value: str) -> str:
        """Return the form token bound to one pre-login cookie."""
        return hmac.new(
            self._secret,
            f"login:{self._kind.value}:{cookie_value}".encode(),
            hashlib.sha256,
        ).hexdigest()


class ConsoleAuth:
    """Authentication operations of one console."""

    def __init__(
        self,
        kind: ConsoleKind,
        session_factory: sessionmaker[Session],
        audit_log: ConsoleAuditLog,
        clock: Clock,
    ) -> None:
        self._kind = kind
        self._session_factory = session_factory
        self._audit_log = audit_log
        self._clock = clock

    def login(
        self,
        user_id: object,
        password: object,
        previous_token: object,
    ) -> str | None:
        """Check the credentials and return a new session token.

        Returns None for every kind of failure: the caller shows one
        single message.
        """
        now = read_clock(self._clock)

        with self._session_factory() as session:
            try:
                check = check_credentials(
                    session=session,
                    user_id=user_id,
                    password=password,
                    console=self._kind,
                    now=now,
                    record_login=True,
                )

                if check.outcome is not CredentialOutcome.SUCCESS:
                    self._record_failure(check)
                    session.commit()
                    return None

                if check.user_id is None:
                    raise RuntimeError("Successful login without account")

                close_session(
                    session=session,
                    raw_token=previous_token,
                    console=self._kind,
                    now=now,
                    reason=SessionEndReason.REPLACED,
                )
                raw_token, session_ref = open_session(
                    session=session,
                    user_id=check.user_id,
                    console=self._kind,
                    now=now,
                )
                self._audit_log.record(
                    AuditEventType.LOGIN_SUCCEEDED,
                    success=True,
                    details={
                        "console": self._kind.value,
                        "user_id": check.user_id,
                        "session_ref": session_ref,
                    },
                )
                session.commit()
            except Exception:
                session.rollback()
                raise

        return raw_token

    def confirm_password(
        self,
        context: SessionContext,
        password: object,
    ) -> bool:
        """Verify again the password of the logged-in user.

        Same check as the login: a wrong password counts as a failed
        attempt and can lock the account.
        """
        now = read_clock(self._clock)

        with self._session_factory() as session:
            try:
                check = check_credentials(
                    session=session,
                    user_id=context.user_id,
                    password=password,
                    console=self._kind,
                    now=now,
                    record_login=False,
                )

                if check.outcome is not CredentialOutcome.SUCCESS:
                    self._record_failure(check, during_session=True)

                session.commit()
            except Exception:
                session.rollback()
                raise

        return check.outcome is CredentialOutcome.SUCCESS

    def resolve(
        self,
        raw_token: object,
    ) -> SessionContext | None:
        """Return the user of a valid session, or None."""
        if (
            not isinstance(raw_token, str)
            or not 0 < len(raw_token) <= MAX_TOKEN_LENGTH
        ):
            return None

        now = read_clock(self._clock)

        with self._session_factory() as session:
            try:
                lookup = resolve_session(
                    session=session,
                    raw_token=raw_token,
                    console=self._kind,
                    now=now,
                )

                if lookup.state in {
                    SessionState.EXPIRED,
                    SessionState.ACCOUNT_UNAVAILABLE,
                }:
                    self._audit_log.record(
                        AuditEventType.SESSION_EXPIRED,
                        success=None,
                        details={
                            "console": self._kind.value,
                            "user_id": lookup.user_id,
                            "session_ref": lookup.session_ref,
                            "reason": (
                                lookup.end_reason.value
                                if lookup.end_reason is not None
                                else None
                            ),
                        },
                    )

                session.commit()
            except Exception:
                session.rollback()
                raise

        if (
            lookup.state is not SessionState.ACTIVE
            or lookup.user_id is None
            or lookup.role is None
            or lookup.session_ref is None
        ):
            return None

        return SessionContext(
            user_id=lookup.user_id,
            role=lookup.role,
            csrf_token=session_csrf_token(self._kind, raw_token),
            session_ref=lookup.session_ref,
            display_name=lookup.display_name,
        )

    def logout(
        self,
        raw_token: object,
    ) -> None:
        """End the session on the server."""
        now = read_clock(self._clock)

        with self._session_factory() as session:
            try:
                closed = close_session(
                    session=session,
                    raw_token=raw_token,
                    console=self._kind,
                    now=now,
                    reason=SessionEndReason.LOGOUT,
                )

                if closed is not None:
                    self._audit_log.record(
                        AuditEventType.LOGOUT,
                        success=True,
                        details={
                            "console": self._kind.value,
                            "user_id": closed.user_id,
                            "session_ref": closed.session_ref,
                        },
                    )

                session.commit()
            except Exception:
                session.rollback()
                raise

    def _record_failure(
        self,
        check: CredentialCheck,
        during_session: bool = False,
    ) -> None:
        """Write the audit events of one failed credential check.

        The identifier is recorded only when the account exists: for an
        unknown identifier the typed text could be anything, even a
        password entered in the wrong field.
        """
        details: dict[str, JsonValue] = {
            "console": self._kind.value,
            "reason": check.outcome.value,
            "during_session": during_session,
        }

        if check.user_id is not None:
            details["user_id"] = check.user_id

        self._audit_log.record(
            AuditEventType.LOGIN_FAILED,
            success=False,
            details=details,
        )

        if check.locked_now and check.user_id is not None:
            self._audit_log.record(
                AuditEventType.ACCOUNT_LOCKED,
                success=None,
                details={
                    "console": self._kind.value,
                    "user_id": check.user_id,
                    "lock_minutes": int(
                        LOCK_DURATION.total_seconds() // 60
                    ),
                },
            )

        if check.closed_session_refs and check.user_id is not None:
            # Distinct from ACCOUNT_LOCKED: it tells that the lock, which
            # anyone who knows the identifier can cause, also ended
            # sessions that were in use.
            closed_refs: list[JsonValue] = list(check.closed_session_refs)
            self._audit_log.record(
                AuditEventType.SESSIONS_CLOSED_BY_LOCK,
                success=None,
                details={
                    "console": self._kind.value,
                    "user_id": check.user_id,
                    "closed_session_count": len(closed_refs),
                    "closed_session_refs": closed_refs,
                },
            )
