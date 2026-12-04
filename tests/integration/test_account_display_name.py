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

from secure_ioc_agent.backend.account_models import AccountError
from secure_ioc_agent.backend.account_service import (
    create_account,
    list_accounts,
)
from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.display_names import (
    normalize_display_name,
    stored_display_name,
)
from secure_ioc_agent.backend.operator_accounts import (
    ROLE_TITLES,
    AccountRole,
    create_auth_schema,
)
from secure_ioc_agent.backend.password_hashing import hash_new_password
from secure_ioc_agent.backend.request_emails import signer_for_account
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


@pytest.mark.parametrize(
    "name",
    [
        "\u3164\u3164",  # HANGUL FILLER: a letter for Python, invisible
        "\u3164 \u3164",
        "\u115f\u1160",  # HANGUL CHOSEONG and JUNGSEONG FILLER
        "\uffa0\uffa0",  # HALFWIDTH HANGUL FILLER
        "\u2800A\u2800",  # BRAILLE PATTERN BLANK around one letter
        "Marta\u3164Ferretti",
        "Marta\u2800Ferretti",
        "A" + "\u0301" * 12,  # a letter under a pile of accents
        "Marta Fe\u0301\u0301\u0301rretti",
        "\u0301Marta Ferretti",  # a mark with nothing to sit on
        "Ma\u034frta Ferretti",  # COMBINING GRAPHEME JOINER, invisible
        "Marta\u200cFerretti",  # ZERO WIDTH NON-JOINER
        "Marta\u200dFerretti",  # ZERO WIDTH JOINER
        "Marta\u2060Ferretti",  # WORD JOINER
        "Marta\ufeffFerretti",  # ZERO WIDTH NO-BREAK SPACE
        "A",
        "A 1",
        "\u3164A",
    ],
)
def test_invisible_display_names_are_refused(name: str) -> None:
    with pytest.raises(AccountError, match="Display name"):
        normalize_display_name(name)


@pytest.mark.parametrize(
    "name",
    [
        "Niccolò Rossi",
        "Ćosić",
        "Niccolo\u0300 Rossi",  # the same accent as a combining mark
        "Đặng Văn Lâm",
        "Ngô Bảo Châu",
        "O'Brien",
        "Jean-Luc",
        "Lu Xun",
    ],
)
def test_names_with_accents_are_accepted(name: str) -> None:
    assert normalize_display_name(name) == name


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


TAMPERED_NAME = "Mario Rossi\r\nBcc: spia@evil.example\r\nX-Inj: 1\u202e"


def _tamper_display_name(database: Path, user_id: str, name: str) -> None:
    """Write a name directly in auth.db, bypassing manage_accounts."""
    connection = sqlite3.connect(database)

    try:
        connection.execute(
            "UPDATE operator_accounts SET display_name = ? WHERE user_id = ?",
            (name, user_id),
        )
        connection.commit()
    finally:
        connection.close()


@pytest.mark.parametrize(
    "stored",
    [TAMPERED_NAME, "\u3164\u3164", "M", "x" * 61, ""],
)
def test_invalid_stored_name_is_ignored(stored: str) -> None:
    assert stored_display_name(stored) is None


def test_valid_stored_name_is_kept() -> None:
    assert stored_display_name(None) is None
    assert stored_display_name("Marta Ferrante") == "Marta Ferrante"


def test_signature_falls_back_to_the_identifier_for_an_invalid_name() -> None:
    signer = signer_for_account("AN-FERRANTE", TAMPERED_NAME, AccountRole.ANALYST)

    assert signer.name == "AN-FERRANTE"
    assert signer.title == "Analista SOC"
    assert signer_for_account(
        "AN-FERRANTE", "Marta Ferrante", AccountRole.ANALYST
    ).name == "Marta Ferrante"


def test_badge_ignores_a_name_tampered_in_the_auth_database(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    _tamper_display_name(tmp_path / "auth.db", "AN-MTBIANCO", TAMPERED_NAME)

    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)
    assert log_in(client, ANALYST_ORIGIN, "AN-MTBIANCO", "analista-prova-0001").status_code == 303
    page = client.get("/").text

    assert '<span class="who-badge">AN-MTBIANCO · analista</span>' in page
    assert "Mario Rossi" not in page
