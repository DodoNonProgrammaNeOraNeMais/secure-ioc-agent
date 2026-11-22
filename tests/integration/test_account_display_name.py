"""Display name and title of the console accounts.

New accounts created with manage_accounts have a display name; accounts
created before it existed keep working and are shown by identifier. An
authentication database created before the column existed gains it at
start-up, without losing any account.
"""

import sqlite3
from collections.abc import Callable
from pathlib import Path

import pytest
from console_helpers import (
    ANALYST_ORIGIN,
    START_TIME,
    create_console_environment,
    log_in,
    make_client,
)
from sqlalchemy import inspect

from secure_ioc_agent.backend.account_service import (
    AccountError,
    create_account,
    list_accounts,
)
from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.operator_accounts import (
    ROLE_TITLES,
    AccountRole,
    create_auth_schema,
)
from secure_ioc_agent.backend.password_hashing import hash_new_password
from secure_ioc_agent.cli.manage_accounts import (
    add_account,
    format_account_lines,
    main,
    parse_arguments,
)

PASSWORD = "password-nome-0001"


def _prompt(text: str) -> str:
    del text
    return PASSWORD


def _factory(path: Path):  # type: ignore[no-untyped-def]
    engine = create_sqlite_engine(f"sqlite+pysqlite:///{path.as_posix()}")
    create_auth_schema(engine)
    return create_session_factory(engine)


def test_titles_follow_the_role() -> None:
    assert ROLE_TITLES == {
        AccountRole.ANALYST: "Analista SOC",
        AccountRole.OPERATOR: "Operatore SOC",
    }


def test_add_stores_the_display_name(tmp_path: Path) -> None:
    factory = _factory(tmp_path / "auth.db")

    summary = add_account(
        factory,
        user_id="AN-FERRANTE",
        role="ANALYST",
        display_name="  Marta Ferrante ",
        password_prompt=_prompt,
    )

    assert summary.display_name == "Marta Ferrante"

    with factory() as session:
        assert list_accounts(session)[0].display_name == "Marta Ferrante"


@pytest.mark.parametrize(
    "name",
    [
        "",
        "   ",
        "M",
        "x" * 61,
        "Marta\nFerretti",
        "Marta\tFerretti",
        "Marta\u202eFerretti",
        "Marta\u200bFerretti",
        "Marta\x1b[31mFerretti",
        "12345",
    ],
)
def test_invalid_display_names_are_refused(tmp_path: Path, name: str) -> None:
    factory = _factory(tmp_path / "auth.db")

    with pytest.raises(AccountError, match="Display name"):
        add_account(
            factory,
            user_id="AN-FERRANTE",
            role="ANALYST",
            display_name=name,
            password_prompt=_prompt,
        )

    with factory() as session:
        assert list_accounts(session) == []


def test_name_is_required_on_the_command_line() -> None:
    with pytest.raises(SystemExit):
        parse_arguments(
            ["--auth-database", "auth.db", "add", "--user-id", "AN-X", "--role", "ANALYST"]
        )

    arguments = parse_arguments(
        [
            "--auth-database",
            "auth.db",
            "add",
            "--user-id",
            "AN-X",
            "--role",
            "ANALYST",
            "--name",
            "Marta Ferrante",
        ]
    )
    assert arguments.name == "Marta Ferrante"


def test_main_add_and_list_show_the_name(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = str(tmp_path / "auth.db")
    monkeypatch.setattr("getpass.getpass", lambda prompt="": PASSWORD)

    main(
        [
            "--auth-database",
            database,
            "add",
            "--user-id",
            "OP-CORNI",
            "--role",
            "OPERATOR",
            "--name",
            "Luca Corni",
        ]
    )
    main(["--auth-database", database, "list"])
    output = capsys.readouterr().out

    assert "Account creato: OP-CORNI (OPERATOR), Luca Corni" in output
    assert "NOME" in output.splitlines()[1]
    assert "Luca Corni" in output.splitlines()[-1]


def test_list_shows_a_dash_for_accounts_without_name(tmp_path: Path) -> None:
    factory = _factory(tmp_path / "auth.db")

    with factory() as session:
        create_account(
            session=session,
            user_id="AN-VECCHIO",
            role="ANALYST",
            password=PASSWORD,
            now=START_TIME,
        )
        session.commit()
        lines = format_account_lines(list_accounts(session))

    assert lines[1].startswith("AN-VECCHIO")
    assert " - " in lines[1]


def _legacy_auth_database(path: Path) -> None:
    """An authentication database as created before display names."""
    record = hash_new_password(PASSWORD)
    connection = sqlite3.connect(path)
    connection.executescript(
        """
        CREATE TABLE operator_accounts (
            user_id VARCHAR(20) NOT NULL PRIMARY KEY,
            role VARCHAR(8) NOT NULL,
            password_hash BLOB NOT NULL,
            password_salt BLOB NOT NULL,
            hash_parameters VARCHAR(64) NOT NULL,
            active BOOLEAN NOT NULL,
            failed_attempts INTEGER NOT NULL,
            locked_until DATETIME,
            created_at DATETIME NOT NULL,
            last_login_at DATETIME
        );
        """
    )
    connection.execute(
        "INSERT INTO operator_accounts VALUES (?, ?, ?, ?, ?, 1, 0, NULL, ?, NULL)",
        (
            "AN-VECCHIO",
            "ANALYST",
            record.password_hash,
            record.salt,
            record.parameters,
            "2026-11-01 10:00:00.000000",
        ),
    )
    connection.commit()
    connection.close()


def test_old_auth_database_gains_the_column_and_keeps_its_accounts(tmp_path: Path) -> None:
    path = tmp_path / "auth.db"
    _legacy_auth_database(path)
    engine = create_sqlite_engine(f"sqlite+pysqlite:///{path.as_posix()}")

    create_auth_schema(engine)
    create_auth_schema(engine)  # idempotent

    columns = {column["name"] for column in inspect(engine).get_columns("operator_accounts")}
    assert "display_name" in columns

    with create_session_factory(engine)() as session:
        accounts = list_accounts(session)

    assert [(account.user_id, account.display_name) for account in accounts] == [
        ("AN-VECCHIO", None)
    ]
    engine.dispose()


Badge = Callable[[str], str]


def test_badge_shows_name_and_role(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)

    with environment.auth_session_factory() as session:
        create_account(
            session=session,
            user_id="AN-FERRANTE",
            role="ANALYST",
            password=PASSWORD,
            now=START_TIME,
            display_name="Marta Ferrante",
        )
        session.commit()

    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)
    assert log_in(client, ANALYST_ORIGIN, "AN-FERRANTE", PASSWORD).status_code == 303

    assert '<span class="who-badge">Marta Ferrante · analista</span>' in client.get("/").text


def test_badge_falls_back_to_the_identifier(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)
    assert log_in(client, ANALYST_ORIGIN, "AN-MTBIANCO", "analista-prova-0001").status_code == 303

    assert '<span class="who-badge">AN-MTBIANCO · analista</span>' in client.get("/").text
