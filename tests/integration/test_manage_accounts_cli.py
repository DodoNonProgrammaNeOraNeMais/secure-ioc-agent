from collections.abc import Callable
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.backend.account_service import AccountError
from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.operator_accounts import (
    AccountRole,
    OperatorAccount,
    create_auth_schema,
)
from secure_ioc_agent.backend.password_hashing import PasswordPolicyError
from secure_ioc_agent.cli.manage_accounts import (
    add_account,
    clear_account_lock,
    main,
    parse_arguments,
    set_account_disabled,
)
from secure_ioc_agent.cli.seed_demo import seed_demo_database

CLI_PASSWORD = "password-da-cli-0001"


def create_factory(tmp_path: Path) -> sessionmaker[Session]:
    engine = create_sqlite_engine(
        f"sqlite+pysqlite:///{(tmp_path / 'auth.db').as_posix()}"
    )
    create_auth_schema(engine)
    return create_session_factory(engine)


def prompts(*answers: str) -> Callable[[str], str]:
    remaining = list(answers)

    def prompt(text: str) -> str:
        del text
        return remaining.pop(0)

    return prompt


def test_add_asks_the_password_twice_and_creates_the_account(
    tmp_path: Path,
) -> None:
    factory = create_factory(tmp_path)
    asked: list[str] = []

    def prompt(text: str) -> str:
        asked.append(text)
        return CLI_PASSWORD

    summary = add_account(
        factory,
        user_id="OP-ROSSI",
        role="OPERATOR",
        display_name="Lorenzo Pizzocolo",
        password_prompt=prompt,
    )

    assert summary.user_id == "OP-ROSSI"
    assert summary.role is AccountRole.OPERATOR
    assert len(asked) == 2


def test_add_rejects_different_passwords_without_creating_anything(
    tmp_path: Path,
) -> None:
    factory = create_factory(tmp_path)

    with pytest.raises(AccountError) as error:
        add_account(
            factory,
            user_id="OP-ROSSI",
            role="OPERATOR",
            display_name="Lorenzo Pizzocolo",
            password_prompt=prompts(CLI_PASSWORD, CLI_PASSWORD + "x"),
        )

    assert CLI_PASSWORD not in str(error.value)

    with factory() as session:
        assert (
            session.scalar(select(func.count()).select_from(OperatorAccount))
            == 0
        )


def test_add_rejects_a_short_password(tmp_path: Path) -> None:
    factory = create_factory(tmp_path)

    with pytest.raises(PasswordPolicyError):
        add_account(
            factory,
            user_id="OP-ROSSI",
            role="OPERATOR",
            display_name="Lorenzo Pizzocolo",
            password_prompt=prompts("corta", "corta"),
        )


def test_command_line_has_no_password_argument() -> None:
    with pytest.raises(SystemExit):
        parse_arguments(
            [
                "--auth-database",
                "auth.db",
                "add",
                "--user-id",
                "OP-ROSSI",
                "--role",
                "OPERATOR",
                "--password",
                CLI_PASSWORD,
            ]
        )


def test_main_add_list_disable_unlock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = str(tmp_path / "auth.db")
    monkeypatch.setattr(
        "getpass.getpass",
        lambda prompt="": CLI_PASSWORD,
    )

    main(
        [
            "--auth-database",
            database,
            "add",
            "--user-id",
            "OP-ROSSI",
            "--role",
            "OPERATOR",
            "--name",
            "Lorenzo Pizzocolo",
        ]
    )
    main(["--auth-database", database, "disable", "--user-id", "OP-ROSSI"])
    main(["--auth-database", database, "unlock", "--user-id", "OP-ROSSI"])
    main(["--auth-database", database, "list"])

    output = capsys.readouterr().out

    assert "Account creato: OP-ROSSI (OPERATOR)" in output
    assert "Account disattivato: OP-ROSSI" in output
    assert "Account sbloccato: OP-ROSSI" in output
    assert "OP-ROSSI" in output.splitlines()[-1]
    assert CLI_PASSWORD not in output
    assert "scrypt" not in output


def test_add_refuses_to_read_a_password_that_would_be_echoed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Under pytest the standard input is not a terminal: getpass could
    # only read the password with echo, so the command must stop.
    database = str(tmp_path / "auth.db")

    with pytest.raises(SystemExit) as exit_info:
        main(
            [
                "--auth-database",
                database,
                "add",
                "--user-id",
                "OP-ROSSI",
                "--role",
                "OPERATOR",
                "--name",
                "Lorenzo Pizzocolo",
            ]
        )

    assert exit_info.value.code == 1
    assert "terminale interattivo" in capsys.readouterr().err

    with create_factory(tmp_path)() as session:
        assert (
            session.scalar(select(func.count()).select_from(OperatorAccount))
            == 0
        )


def test_main_reports_errors_without_traceback(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = str(tmp_path / "auth.db")

    with pytest.raises(SystemExit) as exit_info:
        main(["--auth-database", database, "unlock", "--user-id", "NESSUNO"])

    assert exit_info.value.code == 1
    assert "Errore:" in capsys.readouterr().err


def test_disable_and_unlock_helpers(tmp_path: Path) -> None:
    factory = create_factory(tmp_path)
    add_account(
        factory,
        user_id="AN-BIANCHI",
        role="ANALYST",
        display_name="Lorenzo Pizzocolo",
        password_prompt=prompts(CLI_PASSWORD, CLI_PASSWORD),
    )

    assert set_account_disabled(factory, "AN-BIANCHI").active is False
    assert clear_account_lock(factory, "AN-BIANCHI").failed_attempts == 0


def test_seed_demo_creates_no_account(tmp_path: Path) -> None:
    from secure_ioc_agent.backend.schema import create_database_schema

    engine = create_sqlite_engine(
        f"sqlite+pysqlite:///{(tmp_path / 'demo.db').as_posix()}"
    )
    create_database_schema(engine)
    create_auth_schema(engine)
    factory = create_session_factory(engine)

    seed_demo_database(factory)

    with factory() as session:
        assert (
            session.scalar(select(func.count()).select_from(OperatorAccount))
            == 0
        )

    engine.dispose()
