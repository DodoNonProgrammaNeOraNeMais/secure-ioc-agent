"""Each demonstration database has its own simulated mailbox.

Two databases started with the same --mail-dir used to share outbox/ and
inbox/: the second one found REQ-0007.eml already there and could not
send its own request. The mailbox of a database is now the subfolder
named after the random identifier stored in its demo marker.
"""

from pathlib import Path

import pytest
from console_helpers import create_console_environment
from sqlalchemy import Column, DateTime, Integer, MetaData, String, Table

from secure_ioc_agent.backend.database import create_session_factory
from secure_ioc_agent.backend.demo_marker import (
    DATABASE_ID_PATTERN,
    DEMO_MARKER_TABLE,
    DEMO_MARKER_VALUE,
    demo_database_id,
)
from secure_ioc_agent.backend.operator_accounts import ConsoleKind
from secure_ioc_agent.cli.run_console import build_console_app
from secure_ioc_agent.cli.seed_console_demo import seed_console_demo_database
from secure_ioc_agent.demo.mailbox import (
    MAILBOX_OWNER_FILE,
    MailboxError,
    MailFolder,
    open_database_mailbox,
)
from secure_ioc_agent.web.settings import ConsoleSettingsError
from secure_ioc_agent.web.user_messages import user_message

SIMULATOR_PORT = 8803
ID_A = "a" * 32
ID_B = "b" * 32


def _start(tmp_path: Path, name: str, mail_root: Path) -> str:
    """Seed one demo database in its own folder and start the simulator."""
    folder = tmp_path / name
    folder.mkdir()
    environment = create_console_environment(folder)
    seeded = seed_console_demo_database(
        environment.data_session_factory, clock=environment.clock
    )
    build_console_app(
        kind=ConsoleKind.SIMULATOR,
        database=str(environment.database_path),
        auth_database=str(folder / "auth.db"),
        log_directory=str(environment.log_directory),
        port=SIMULATOR_PORT,
        demo=True,
        mail_directory=str(mail_root),
    )
    return seeded.database_id


def test_two_databases_with_the_same_mail_root_do_not_collide(
    tmp_path: Path,
) -> None:
    mail_root = tmp_path / "mail"
    first = _start(tmp_path, "uno", mail_root)
    second = _start(tmp_path, "due", mail_root)

    assert first != second
    assert DATABASE_ID_PATTERN.fullmatch(first)
    assert DATABASE_ID_PATTERN.fullmatch(second)

    # The same request number is written once in each mailbox.
    for identifier in (first, second):
        mailbox = open_database_mailbox(mail_root, identifier)
        mailbox.write_new(MailFolder.OUTBOX, "REQ-0007", b"Subject: x\r\n\r\nx")
        assert (mail_root / identifier / "outbox" / "REQ-0007.eml").is_file()
        assert (
            (mail_root / identifier / MAILBOX_OWNER_FILE)
            .read_text(encoding="ascii")
            .strip()
            == identifier
        )


def test_folder_of_another_database_is_refused(tmp_path: Path) -> None:
    open_database_mailbox(tmp_path, ID_A)
    # A folder named after B that names A inside: refused for B.
    (tmp_path / ID_B).mkdir()
    (tmp_path / ID_B / MAILBOX_OWNER_FILE).write_text(ID_A, encoding="ascii")

    with pytest.raises(MailboxError, match="another database") as raised:
        open_database_mailbox(tmp_path, ID_B)

    assert "non appartiene a questo database" in user_message(raised.value)


def test_folder_without_owner_file_is_refused(tmp_path: Path) -> None:
    (tmp_path / ID_A / "outbox").mkdir(parents=True)

    with pytest.raises(MailboxError, match="another database"):
        open_database_mailbox(tmp_path, ID_A)


def test_mail_dir_pointing_at_a_database_mailbox_is_refused(
    tmp_path: Path,
) -> None:
    open_database_mailbox(tmp_path, ID_A)

    with pytest.raises(MailboxError, match="mailbox of a database") as raised:
        open_database_mailbox(tmp_path / ID_A, ID_B)

    assert "cartella radice" in user_message(raised.value)


def test_invalid_identifier_is_refused(tmp_path: Path) -> None:
    for identifier in ("", "../x", "A" * 32, "a" * 31):
        with pytest.raises(MailboxError):
            open_database_mailbox(tmp_path, identifier)

    assert list(tmp_path.iterdir()) == []


def test_demo_database_of_the_previous_version_is_refused(
    tmp_path: Path,
) -> None:
    """A marker without identifier: the simulator asks for a new database."""
    environment = create_console_environment(tmp_path)
    old_marker = Table(
        DEMO_MARKER_TABLE,
        MetaData(),
        Column("id", Integer, primary_key=True),
        Column("created_by", String(40), nullable=False),
        Column("created_at", DateTime(timezone=True), nullable=False),
    )

    with environment.data_session_factory() as session:
        connection = session.connection()
        old_marker.create(connection)
        connection.execute(
            old_marker.insert().values(
                id=1,
                created_by=DEMO_MARKER_VALUE,
                created_at=environment.clock(),
            )
        )
        session.commit()
        engine = session.get_bind()

    assert demo_database_id(engine) is None  # type: ignore[arg-type]

    with pytest.raises(ConsoleSettingsError, match="versione precedente"):
        build_console_app(
            kind=ConsoleKind.SIMULATOR,
            database=str(environment.database_path),
            auth_database=str(tmp_path / "auth.db"),
            log_directory=str(environment.log_directory),
            port=SIMULATOR_PORT,
            demo=True,
            mail_directory=str(tmp_path / "mail"),
        )

    assert not (tmp_path / "mail").exists()


def test_seeded_identifier_is_stored_in_the_marker(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    seeded = seed_console_demo_database(
        environment.data_session_factory, clock=environment.clock
    )

    with create_session_factory(
        environment.data_session_factory.kw["bind"]
    )() as session:
        engine = session.get_bind()

    assert demo_database_id(engine) == seeded.database_id  # type: ignore[arg-type]
