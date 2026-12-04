from datetime import timedelta
from pathlib import Path

import pytest
from console_helpers import (
    ANALYST_ID,
    ANALYST_PASSWORD,
    OPERATOR_ID,
    OPERATOR_PASSWORD,
    START_TIME,
    ConsoleEnvironment,
    create_console_environment,
)
from sqlalchemy import inspect, select

from secure_ioc_agent.backend import password_hashing
from secure_ioc_agent.backend.account_models import (
    AccountError,
    CredentialOutcome,
    SessionLookup,
    SessionState,
)
from secure_ioc_agent.backend.account_service import (
    check_credentials,
    create_account,
    disable_account,
    list_accounts,
    unlock_account,
)
from secure_ioc_agent.backend.database import create_sqlite_engine
from secure_ioc_agent.backend.operator_accounts import (
    AccountRole,
    ConsoleKind,
    ConsoleSession,
    OperatorAccount,
    SessionEndReason,
    create_auth_schema,
)
from secure_ioc_agent.backend.password_hashing import (
    PasswordPolicyError,
    PasswordRecord,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.backend.session_service import (
    close_session,
    hash_session_token,
    open_session,
    resolve_session,
)


def check(
    environment: ConsoleEnvironment,
    user_id: object,
    password: object,
    console: ConsoleKind = ConsoleKind.ANALYST,
) -> CredentialOutcome:
    with environment.auth_session_factory() as session:
        result = check_credentials(
            session=session,
            user_id=user_id,
            password=password,
            console=console,
            now=environment.clock(),
            record_login=True,
        )
        session.commit()

    return result.outcome


def test_auth_tables_are_separate_from_the_ioc_schema() -> None:
    auth_engine = create_sqlite_engine("sqlite+pysqlite:///:memory:")
    main_engine = create_sqlite_engine("sqlite+pysqlite:///:memory:")

    create_auth_schema(auth_engine)
    create_database_schema(main_engine)

    assert set(inspect(auth_engine).get_table_names()) == {
        "console_sessions",
        "operator_accounts",
    }
    assert "operator_accounts" not in inspect(main_engine).get_table_names()
    assert "console_sessions" not in inspect(main_engine).get_table_names()

    auth_engine.dispose()
    main_engine.dispose()


def test_account_stores_hash_salt_and_parameters_not_the_password(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)

    with environment.auth_session_factory() as session:
        account = session.get(OperatorAccount, ANALYST_ID)

        assert account is not None
        assert account.role is AccountRole.ANALYST
        assert len(account.password_salt) == 16
        assert len(account.password_hash) == 32
        assert account.hash_parameters == "scrypt$n=16384$r=8$p=1$dklen=32"
        assert account.active is True
        assert account.failed_attempts == 0
        assert account.locked_until is None
        assert account.last_login_at is None

    database_bytes = (tmp_path / "auth.db").read_bytes()
    assert ANALYST_PASSWORD.encode() not in database_bytes


@pytest.mark.parametrize(
    "user_id",
    ["op-rossi", "OP ROSSI", "", "-OP", "A" * 21, "OP_ROSSI", 7],
)
def test_rejects_user_ids_outside_the_project_format(
    tmp_path: Path,
    user_id: object,
) -> None:
    environment = create_console_environment(tmp_path)

    with (
        environment.auth_session_factory() as session,
        pytest.raises(AccountError),
    ):
        create_account(
            session=session,
            user_id=user_id,
            role="ANALYST",
            password="una-password-lunga",
            now=START_TIME,
        )


def test_rejects_duplicate_account_unknown_role_and_short_password(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)

    with environment.auth_session_factory() as session:
        with pytest.raises(AccountError, match="already exists"):
            create_account(
                session=session,
                user_id=ANALYST_ID,
                role="ANALYST",
                password="un-altra-password-01",
                now=START_TIME,
            )

        with pytest.raises(AccountError, match="Role"):
            create_account(
                session=session,
                user_id="AN-NUOVO",
                role="ADMIN",
                password="una-password-lunga",
                now=START_TIME,
            )

        with pytest.raises(PasswordPolicyError):
            create_account(
                session=session,
                user_id="AN-NUOVO",
                role="ANALYST",
                password="corta",
                now=START_TIME,
            )


def test_credentials_outcomes(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)

    assert (
        check(environment, ANALYST_ID, ANALYST_PASSWORD)
        is CredentialOutcome.SUCCESS
    )
    assert (
        check(environment, ANALYST_ID, "password-sbagliata")
        is CredentialOutcome.WRONG_CREDENTIAL
    )
    assert (
        check(environment, "AN-NESSUNO", ANALYST_PASSWORD)
        is CredentialOutcome.UNKNOWN_USER
    )
    assert (
        check(environment, None, None) is CredentialOutcome.UNKNOWN_USER
    )
    assert (
        check(
            environment,
            ANALYST_ID,
            ANALYST_PASSWORD,
            console=ConsoleKind.OPERATOR,
        )
        is CredentialOutcome.ROLE_NOT_ALLOWED
    )
    assert (
        check(
            environment,
            OPERATOR_ID,
            OPERATOR_PASSWORD,
            console=ConsoleKind.ANALYST,
        )
        is CredentialOutcome.SUCCESS
    )


def test_hash_is_computed_also_for_unknown_user(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    environment = create_console_environment(tmp_path)
    calls: list[str] = []
    original = password_hashing.burn_verification_time

    def recording_burn(password: str) -> None:
        calls.append("burn")
        original(password)

    monkeypatch.setattr(
        "secure_ioc_agent.backend.account_service.burn_verification_time",
        recording_burn,
    )

    check(environment, "AN-NESSUNO", "qualunque-password")
    check(environment, "non valido", "qualunque-password")

    assert calls == ["burn", "burn"]


def test_hash_is_computed_also_for_disabled_and_locked_accounts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    environment = create_console_environment(tmp_path)
    calls: list[str] = []
    original = password_hashing.verify_password
    original_burn = password_hashing.burn_verification_time

    def recording_verify(password: str, record: PasswordRecord) -> bool:
        calls.append("verify")
        return original(password, record)

    def recording_burn(password: str) -> None:
        calls.append("burn")
        original_burn(password)

    with environment.auth_session_factory() as session:
        disable_account(session, ANALYST_ID, now=START_TIME)
        account = session.get(OperatorAccount, OPERATOR_ID)
        assert account is not None
        account.locked_until = START_TIME + timedelta(minutes=10)
        session.commit()

    monkeypatch.setattr(
        "secure_ioc_agent.backend.account_service.verify_password",
        recording_verify,
    )
    monkeypatch.setattr(
        "secure_ioc_agent.backend.account_service.burn_verification_time",
        recording_burn,
    )

    assert (
        check(environment, ANALYST_ID, ANALYST_PASSWORD)
        is CredentialOutcome.DISABLED
    )
    assert (
        check(environment, OPERATOR_ID, OPERATOR_PASSWORD)
        is CredentialOutcome.LOCKED
    )
    # One discarded hash per request, as slow as a real verification:
    # the stored hash of a locked or disabled account is never compared.
    assert calls == ["burn", "burn"]


def test_account_locks_after_five_failures_for_fifteen_minutes(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)

    for _ in range(4):
        assert (
            check(environment, ANALYST_ID, "password-sbagliata")
            is CredentialOutcome.WRONG_CREDENTIAL
        )

    assert (
        check(environment, ANALYST_ID, ANALYST_PASSWORD)
        is CredentialOutcome.SUCCESS
    )

    for _ in range(5):
        assert (
            check(environment, ANALYST_ID, "password-sbagliata")
            is CredentialOutcome.WRONG_CREDENTIAL
        )

    with environment.auth_session_factory() as session:
        account = session.get(OperatorAccount, ANALYST_ID)
        assert account is not None
        assert account.failed_attempts == 5
        assert account.locked_until is not None

    assert (
        check(environment, ANALYST_ID, ANALYST_PASSWORD)
        is CredentialOutcome.LOCKED
    )

    environment.clock.advance(minutes=14, seconds=59)
    assert (
        check(environment, ANALYST_ID, ANALYST_PASSWORD)
        is CredentialOutcome.LOCKED
    )

    environment.clock.advance(seconds=1)
    assert (
        check(environment, ANALYST_ID, ANALYST_PASSWORD)
        is CredentialOutcome.SUCCESS
    )


def test_fifth_failure_reports_the_lock_once(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    locked_flags: list[bool] = []

    for _ in range(6):
        with environment.auth_session_factory() as session:
            result = check_credentials(
                session=session,
                user_id=ANALYST_ID,
                password="password-sbagliata",
                console=ConsoleKind.ANALYST,
                now=environment.clock(),
                record_login=True,
            )
            session.commit()
            locked_flags.append(result.locked_now)

    assert locked_flags == [False, False, False, False, True, False]


def test_unlock_clears_lock_and_counter(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)

    for _ in range(5):
        check(environment, ANALYST_ID, "password-sbagliata")

    with environment.auth_session_factory() as session:
        summary = unlock_account(session, ANALYST_ID)
        session.commit()

    assert summary.failed_attempts == 0
    assert summary.locked_until is None
    assert (
        check(environment, ANALYST_ID, ANALYST_PASSWORD)
        is CredentialOutcome.SUCCESS
    )


def test_list_accounts_has_no_hash_fields(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)

    with environment.auth_session_factory() as session:
        summaries = list_accounts(session)

    assert [summary.user_id for summary in summaries] == [
        ANALYST_ID,
        OPERATOR_ID,
    ]
    assert not any(
        "hash" in name or "salt" in name
        for name in type(summaries[0]).__dataclass_fields__
    )


def test_session_token_is_stored_only_as_sha256(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)

    with environment.auth_session_factory() as session:
        raw_token, session_ref = open_session(
            session=session,
            user_id=ANALYST_ID,
            console=ConsoleKind.ANALYST,
            now=environment.clock(),
        )
        session.commit()

        stored = session.scalars(select(ConsoleSession)).one()

    assert len(raw_token) >= 43
    assert stored.token_hash == hash_session_token(raw_token)
    assert stored.token_hash != raw_token
    assert session_ref == stored.token_hash[:12]
    assert raw_token.encode() not in (tmp_path / "auth.db").read_bytes()


def resolve(
    environment: ConsoleEnvironment,
    raw_token: object,
    console: ConsoleKind = ConsoleKind.ANALYST,
) -> SessionLookup:
    with environment.auth_session_factory() as session:
        lookup = resolve_session(
            session=session,
            raw_token=raw_token,
            console=console,
            now=environment.clock(),
        )
        session.commit()

    return lookup


def open_for(
    environment: ConsoleEnvironment,
    user_id: str,
    console: ConsoleKind = ConsoleKind.ANALYST,
) -> str:
    with environment.auth_session_factory() as session:
        raw_token, _ = open_session(
            session=session,
            user_id=user_id,
            console=console,
            now=environment.clock(),
        )
        session.commit()

    return raw_token


def test_session_expires_after_fifteen_minutes_of_inactivity(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    raw_token = open_for(environment, ANALYST_ID)

    environment.clock.advance(minutes=14, seconds=59)
    assert resolve(environment, raw_token).state is SessionState.ACTIVE

    environment.clock.advance(minutes=14, seconds=59)
    assert resolve(environment, raw_token).state is SessionState.ACTIVE

    environment.clock.advance(minutes=15)
    expired = resolve(environment, raw_token)

    assert expired.state is SessionState.EXPIRED
    assert expired.end_reason is SessionEndReason.IDLE_TIMEOUT
    assert resolve(environment, raw_token).state is SessionState.ENDED


def test_session_expires_after_eight_hours_even_if_active(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    raw_token = open_for(environment, ANALYST_ID)

    for _ in range(47):
        environment.clock.advance(minutes=10)
        assert resolve(environment, raw_token).state is SessionState.ACTIVE

    environment.clock.advance(minutes=10)
    expired = resolve(environment, raw_token)

    assert expired.state is SessionState.EXPIRED
    assert expired.end_reason is SessionEndReason.ABSOLUTE_TIMEOUT


def test_session_is_bound_to_the_console_that_issued_it(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    raw_token = open_for(environment, OPERATOR_ID, ConsoleKind.ANALYST)

    assert (
        resolve(environment, raw_token, ConsoleKind.OPERATOR).state
        is SessionState.MISSING
    )
    assert (
        resolve(environment, raw_token, ConsoleKind.ANALYST).state
        is SessionState.ACTIVE
    )


@pytest.mark.parametrize("raw_token", [None, "", "x" * 129, 5, "ignoto"])
def test_unknown_or_malformed_tokens_resolve_to_missing(
    tmp_path: Path,
    raw_token: object,
) -> None:
    environment = create_console_environment(tmp_path)

    assert resolve(environment, raw_token).state is SessionState.MISSING


def test_logout_ends_the_session_on_the_server(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    raw_token = open_for(environment, ANALYST_ID)

    with environment.auth_session_factory() as session:
        closed = close_session(
            session=session,
            raw_token=raw_token,
            console=ConsoleKind.ANALYST,
            now=environment.clock(),
            reason=SessionEndReason.LOGOUT,
        )
        again = close_session(
            session=session,
            raw_token=raw_token,
            console=ConsoleKind.ANALYST,
            now=environment.clock(),
            reason=SessionEndReason.LOGOUT,
        )
        session.commit()

    assert closed is not None
    assert again is None
    assert resolve(environment, raw_token).state is SessionState.ENDED


def test_disabling_or_locking_the_account_ends_its_sessions(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    analyst_token = open_for(environment, ANALYST_ID)
    operator_token = open_for(environment, OPERATOR_ID)

    with environment.auth_session_factory() as session:
        disable_account(session, ANALYST_ID, now=environment.clock())
        session.commit()

    for _ in range(5):
        check(environment, OPERATOR_ID, "password-sbagliata")

    assert resolve(environment, analyst_token).state is SessionState.ENDED
    assert resolve(environment, operator_token).state is SessionState.ENDED


def test_role_change_ends_a_session_no_longer_allowed(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    raw_token = open_for(environment, OPERATOR_ID, ConsoleKind.OPERATOR)

    with environment.auth_session_factory() as session:
        account = session.get(OperatorAccount, OPERATOR_ID)
        assert account is not None
        account.role = AccountRole.ANALYST
        session.commit()

    lookup = resolve(environment, raw_token, ConsoleKind.OPERATOR)

    assert lookup.state is SessionState.ACCOUNT_UNAVAILABLE
