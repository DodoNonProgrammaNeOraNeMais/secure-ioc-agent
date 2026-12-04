"""The five-attempt lock must hold when requests overlap in time (F-01).

Every test starts its threads together with a ``threading.Barrier`` and
slows the real hash comparison down, so that all the requests are in
flight at the same moment.
"""

import threading
import time
from pathlib import Path

import pytest
from console_helpers import (
    ANALYST_ID,
    ANALYST_ORIGIN,
    ANALYST_PASSWORD,
    OPERATOR_ID,
    OPERATOR_PASSWORD,
    ConsoleEnvironment,
    create_console_environment,
    csrf_from,
    make_client,
    post_form,
)

from secure_ioc_agent.backend import password_hashing
from secure_ioc_agent.backend.account_models import CredentialOutcome
from secure_ioc_agent.backend.account_service import (
    MAX_FAILED_ATTEMPTS,
    check_credentials,
)
from secure_ioc_agent.backend.operator_accounts import (
    ConsoleKind,
    OperatorAccount,
)
from secure_ioc_agent.backend.password_hashing import PasswordRecord
from secure_ioc_agent.backend.session_service import (
    open_session,
    session_reference,
)
from secure_ioc_agent.web.auth import ConsoleAuth

THREADS = 16
VERIFY_DELAY_SECONDS = 0.25


class VerifyRecorder:
    """Count the comparisons with the stored hash and keep them slow."""

    def __init__(self) -> None:
        self.calls = 0
        self._lock = threading.Lock()
        self._original = password_hashing.verify_password

    def __call__(self, password: str, record: PasswordRecord) -> bool:
        with self._lock:
            self.calls += 1

        matches = self._original(password, record)
        # Keeps every request in flight while the others arrive.
        time.sleep(VERIFY_DELAY_SECONDS)

        return matches


@pytest.fixture
def recorder(monkeypatch: pytest.MonkeyPatch) -> VerifyRecorder:
    verify_recorder = VerifyRecorder()
    monkeypatch.setattr(
        "secure_ioc_agent.backend.account_service.verify_password",
        verify_recorder,
    )
    return verify_recorder


def account_state(
    environment: ConsoleEnvironment,
    user_id: str,
) -> tuple[int, bool]:
    with environment.auth_session_factory() as session:
        account = session.get(OperatorAccount, user_id)
        assert account is not None
        return account.failed_attempts, account.locked_until is not None


def wrong_credential_events(
    environment: ConsoleEnvironment,
    kind: ConsoleKind,
) -> int:
    count = 0

    for event in environment.audit_events(kind):
        details = event["details"]

        if (
            event["event"] == "LOGIN_FAILED"
            and isinstance(details, dict)
            and details["reason"] == "WRONG_CREDENTIAL"
        ):
            count += 1

    return count


def run_together(work: list[threading.Thread]) -> None:
    for thread in work:
        thread.start()

    for thread in work:
        thread.join(timeout=60)
        assert not thread.is_alive()


def test_simultaneous_logins_evaluate_at_most_five_passwords(
    tmp_path: Path,
    recorder: VerifyRecorder,
) -> None:
    environment = create_console_environment(tmp_path)
    app = environment.analyst_app()
    prepared = []

    for index in range(THREADS):
        client = make_client(app, ANALYST_ORIGIN)
        token = csrf_from(client.get("/login"))
        # The correct password is the last one of the burst.
        password = (
            ANALYST_PASSWORD
            if index == THREADS - 1
            else f"password-errata-{index:04d}"
        )
        prepared.append((client, token, password))

    start = threading.Barrier(THREADS)
    statuses = [0] * THREADS

    def attempt(index: int) -> None:
        client, token, password = prepared[index]
        start.wait(timeout=30)
        statuses[index] = post_form(
            client,
            "/login",
            {
                "user_id": ANALYST_ID,
                "password": password,
                "csrf_token": token,
            },
            ANALYST_ORIGIN,
        ).status_code

    run_together(
        [
            threading.Thread(target=attempt, args=(index,))
            for index in range(THREADS)
        ]
    )

    failed_attempts, _ = account_state(environment, ANALYST_ID)
    wrong_events = wrong_credential_events(environment, ConsoleKind.ANALYST)

    assert set(statuses) <= {303, 401}
    assert recorder.calls <= MAX_FAILED_ATTEMPTS
    assert failed_attempts <= MAX_FAILED_ATTEMPTS
    assert wrong_events <= MAX_FAILED_ATTEMPTS
    # No login once five wrong passwords have been evaluated.
    assert not (303 in statuses and wrong_events >= MAX_FAILED_ATTEMPTS)
    assert statuses.count(303) <= 1


def test_simultaneous_wrong_logins_lock_the_account_at_five(
    tmp_path: Path,
    recorder: VerifyRecorder,
) -> None:
    environment = create_console_environment(tmp_path)
    auth = ConsoleAuth(
        kind=ConsoleKind.ANALYST,
        session_factory=environment.auth_session_factory,
        audit_log=environment.audit_log(ConsoleKind.ANALYST),
        clock=environment.clock,
    )
    start = threading.Barrier(THREADS)
    tokens: list[str | None] = [None] * THREADS

    def attempt(index: int) -> None:
        start.wait(timeout=30)
        tokens[index] = auth.login(
            ANALYST_ID,
            f"password-errata-{index:04d}",
            None,
        )

    run_together(
        [
            threading.Thread(target=attempt, args=(index,))
            for index in range(THREADS)
        ]
    )

    assert tokens == [None] * THREADS
    assert recorder.calls == MAX_FAILED_ATTEMPTS
    assert account_state(environment, ANALYST_ID) == (
        MAX_FAILED_ATTEMPTS,
        True,
    )
    assert (
        wrong_credential_events(environment, ConsoleKind.ANALYST)
        == MAX_FAILED_ATTEMPTS
    )

    names = [
        event["event"]
        for event in environment.audit_events(ConsoleKind.ANALYST)
    ]

    assert names.count("LOGIN_FAILED") == THREADS
    assert names.count("ACCOUNT_LOCKED") == 1

    # The correct password after the burst is refused: the lock holds.
    assert auth.login(ANALYST_ID, ANALYST_PASSWORD, None) is None
    assert recorder.calls == MAX_FAILED_ATTEMPTS


def test_simultaneous_decision_confirmations_evaluate_at_most_five(
    tmp_path: Path,
    recorder: VerifyRecorder,
) -> None:
    environment = create_console_environment(tmp_path)
    auth = ConsoleAuth(
        kind=ConsoleKind.OPERATOR,
        session_factory=environment.auth_session_factory,
        audit_log=environment.audit_log(ConsoleKind.OPERATOR),
        clock=environment.clock,
    )
    raw_token = auth.login(OPERATOR_ID, OPERATOR_PASSWORD, None)

    assert raw_token is not None

    context = auth.resolve(raw_token)

    assert context is not None

    calls_after_login = recorder.calls
    start = threading.Barrier(THREADS)
    confirmed = [True] * THREADS

    def attempt(index: int) -> None:
        start.wait(timeout=30)
        # The correct password is the last one of the burst.
        password = (
            OPERATOR_PASSWORD
            if index == THREADS - 1
            else f"password-errata-{index:04d}"
        )
        confirmed[index] = auth.confirm_password(context, password)

    run_together(
        [
            threading.Thread(target=attempt, args=(index,))
            for index in range(THREADS)
        ]
    )

    failed_attempts, _ = account_state(environment, OPERATOR_ID)
    wrong_events = wrong_credential_events(environment, ConsoleKind.OPERATOR)

    assert recorder.calls - calls_after_login <= MAX_FAILED_ATTEMPTS
    assert failed_attempts <= MAX_FAILED_ATTEMPTS
    assert wrong_events <= MAX_FAILED_ATTEMPTS
    assert confirmed[:-1] == [False] * (THREADS - 1)
    assert not (confirmed[-1] and wrong_events >= MAX_FAILED_ATTEMPTS)


def test_counter_never_exceeds_five_in_sequence(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    outcomes = []

    for _ in range(9):
        with environment.auth_session_factory() as session:
            outcomes.append(
                check_credentials(
                    session=session,
                    user_id=ANALYST_ID,
                    password="password-errata-0001",
                    console=ConsoleKind.ANALYST,
                    now=environment.clock(),
                    record_login=True,
                ).outcome
            )
            session.commit()

    assert outcomes == [CredentialOutcome.WRONG_CREDENTIAL] * 5 + [
        CredentialOutcome.LOCKED
    ] * 4
    assert account_state(environment, ANALYST_ID) == (5, True)


def test_correct_password_on_the_fifth_attempt_still_logs_in(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)

    def outcome(password: str) -> CredentialOutcome:
        with environment.auth_session_factory() as session:
            result = check_credentials(
                session=session,
                user_id=ANALYST_ID,
                password=password,
                console=ConsoleKind.ANALYST,
                now=environment.clock(),
                record_login=True,
            )
            session.commit()
            return result.outcome

    for _ in range(4):
        assert outcome("password-errata-0001") is (
            CredentialOutcome.WRONG_CREDENTIAL
        )

    assert outcome(ANALYST_PASSWORD) is CredentialOutcome.SUCCESS
    assert account_state(environment, ANALYST_ID) == (0, False)


def test_interrupted_attempt_keeps_its_slot(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)

    for expected in range(1, 6):
        with environment.auth_session_factory() as session:
            check_credentials(
                session=session,
                user_id=ANALYST_ID,
                password=ANALYST_PASSWORD,
                console=ConsoleKind.ANALYST,
                now=environment.clock(),
                record_login=True,
            )
            # The caller fails before committing, for example because
            # the audit file cannot be written.
            session.rollback()

        failed_attempts, locked = account_state(environment, ANALYST_ID)

        assert failed_attempts == expected
        assert locked is (expected == 5)

    environment.clock.advance(minutes=15)

    with environment.auth_session_factory() as session:
        result = check_credentials(
            session=session,
            user_id=ANALYST_ID,
            password=ANALYST_PASSWORD,
            console=ConsoleKind.ANALYST,
            now=environment.clock(),
            record_login=True,
        )
        session.commit()

    assert result.outcome is CredentialOutcome.SUCCESS
    assert account_state(environment, ANALYST_ID) == (0, False)


def test_correct_password_on_the_wrong_console_is_not_counted(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)

    for _ in range(7):
        with environment.auth_session_factory() as session:
            result = check_credentials(
                session=session,
                user_id=ANALYST_ID,
                password=ANALYST_PASSWORD,
                console=ConsoleKind.OPERATOR,
                now=environment.clock(),
                record_login=True,
            )
            session.commit()

        assert result.outcome is CredentialOutcome.ROLE_NOT_ALLOWED
        assert account_state(environment, ANALYST_ID) == (0, False)


def test_lock_reports_the_sessions_it_closes(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    auth = ConsoleAuth(
        kind=ConsoleKind.ANALYST,
        session_factory=environment.auth_session_factory,
        audit_log=environment.audit_log(ConsoleKind.ANALYST),
        clock=environment.clock,
    )

    with environment.auth_session_factory() as session:
        open_references = sorted(
            open_session(
                session=session,
                user_id=OPERATOR_ID,
                console=console,
                now=environment.clock(),
            )[1]
            for console in (ConsoleKind.OPERATOR, ConsoleKind.ANALYST)
        )
        session.commit()

    for _ in range(5):
        assert auth.login(OPERATOR_ID, "password-errata-0001", None) is None

    events = environment.audit_events(ConsoleKind.ANALYST)
    closed = [
        event for event in events if event["event"] == "SESSIONS_CLOSED_BY_LOCK"
    ]

    assert [event["event"] for event in events].count("ACCOUNT_LOCKED") == 1
    assert len(closed) == 1

    details = closed[0]["details"]

    assert isinstance(details, dict)
    assert details["console"] == "ANALYST"
    assert details["user_id"] == OPERATOR_ID
    assert details["closed_session_count"] == 2

    references = details["closed_session_refs"]

    assert isinstance(references, list)
    assert sorted(str(reference) for reference in references) == (
        open_references
    )
    assert all(len(str(reference)) == 12 for reference in references)
    assert session_reference("a" * 64) == "a" * 12


def test_lock_without_open_sessions_writes_no_closure_event(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    auth = ConsoleAuth(
        kind=ConsoleKind.ANALYST,
        session_factory=environment.auth_session_factory,
        audit_log=environment.audit_log(ConsoleKind.ANALYST),
        clock=environment.clock,
    )

    for _ in range(5):
        assert auth.login(ANALYST_ID, "password-errata-0001", None) is None

    names = [
        event["event"]
        for event in environment.audit_events(ConsoleKind.ANALYST)
    ]

    assert names.count("ACCOUNT_LOCKED") == 1
    assert "SESSIONS_CLOSED_BY_LOCK" not in names
