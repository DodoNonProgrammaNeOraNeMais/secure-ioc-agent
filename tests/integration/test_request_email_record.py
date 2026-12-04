"""Request email registered in the database and signed by the analyst.

When the simulator sends a request, the email to the customer is stored
in the database in the same transaction that marks the request SENT, with
the same text as the .eml file. The signature names the account that
created the request. Databases created before the table existed keep
working: the table is added at start-up where the database is writable,
and read-only readers treat it as absent.
"""

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, inspect, select

from secure_ioc_agent.audit.console_audit import (
    SIMULATOR_CONSOLE_AUDIT_FILE,
    SIMULATOR_CONSOLE_RUN_ID,
    ConsoleAuditLog,
)
from secure_ioc_agent.audit.jsonl_logger import AuditLoggingError
from secure_ioc_agent.backend.database import (
    create_readonly_sqlite_engine,
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.models import RequestEmail, ValidationRequest
from secure_ioc_agent.backend.operator_accounts import AccountRole
from secure_ioc_agent.backend.request_emails import (
    REQUEST_EMAIL_TABLE,
    EmailSigner,
    load_request_email,
    signer_for_account,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.backend.validation_request_service import parse_indicator_lines
from secure_ioc_agent.cli.seed_console_demo import seed_console_demo_database
from secure_ioc_agent.demo.console_demo_data import (
    DEMO_ANALYSTS,
    RESEGONE_EMAIL,
    RESEGONE_ID,
)
from secure_ioc_agent.demo.mailbox import (
    COMPANY_SENDER,
    MailFolder,
    SimulatedMailbox,
    parse_email,
)
from secure_ioc_agent.demo.simulator_service import create_and_send_request

START = datetime(2026, 11, 21, 9, 0, tzinfo=UTC)
SIGNER = EmailSigner(name="Marta Ferrante", title="Analista SOC")
USER_ID = "AN-FERRANTE"
NEW_IP = "203.0.113.45"
NEW_SHA = "b" * 64
DEFANG_NOTE = "Gli indirizzi IPv4 sono scritti in forma non cliccabile"


def _database(tmp_path: Path):  # type: ignore[no-untyped-def]
    engine = create_sqlite_engine(f"sqlite+pysqlite:///{(tmp_path / 'ioc.db').as_posix()}")
    create_database_schema(engine)
    factory = create_session_factory(engine)
    seed_console_demo_database(factory, clock=lambda: START - timedelta(minutes=30))
    return engine, factory


def _send(  # type: ignore[no-untyped-def]
    tmp_path: Path,
    factory,
    audit_path: Path | None = None,
    note: object = None,
    indicator_text: str = NEW_IP,
):
    path = audit_path or tmp_path / "logs" / SIMULATOR_CONSOLE_AUDIT_FILE
    path.parent.mkdir(exist_ok=True)
    mailbox = SimulatedMailbox(tmp_path / "mail")
    parsed = parse_indicator_lines(indicator_text)
    sent = create_and_send_request(
        session_factory=factory,
        mailbox=mailbox,
        audit_log=ConsoleAuditLog(path, run_id=SIMULATOR_CONSOLE_RUN_ID, clock=lambda: START),
        clock=lambda: START,
        user_id=USER_ID,
        signer=SIGNER,
        customer_id=RESEGONE_ID,
        indicator_text=indicator_text,
        raw_actions={line.key: line.default_action.value for line in parsed.accepted},
        note=note,
        acknowledged_rejections="0",
    )
    return sent, mailbox


def test_signer_comes_from_the_account() -> None:
    assert signer_for_account("AN-FERRANTE", "Marta Ferrante", AccountRole.ANALYST) == SIGNER
    assert signer_for_account("OP-CORNI", "Luca Corni", AccountRole.OPERATOR) == EmailSigner(
        "Luca Corni", "Operatore SOC"
    )
    # Accounts created before names existed sign with their identifier.
    assert signer_for_account("AN-VECCHIO", None, AccountRole.ANALYST) == EmailSigner(
        "AN-VECCHIO", "Analista SOC"
    )


def test_sent_request_email_is_stored_with_the_eml_text(tmp_path: Path) -> None:
    engine, factory = _database(tmp_path)

    sent, mailbox = _send(tmp_path, factory, note="Visti nei log del firewall.")

    eml = parse_email((mailbox.directory(MailFolder.OUTBOX) / sent.outbox_file).read_bytes())

    with factory() as session:
        stored = load_request_email(session, sent.request_id)
        request = session.get(ValidationRequest, sent.request_id)

    assert stored is not None and request is not None
    assert stored.sender == COMPANY_SENDER == eml.sender
    assert stored.recipient == RESEGONE_EMAIL
    assert (stored.recipient,) == eml.recipients
    assert stored.subject == eml.subject == f"Richiesta di validazione IOC {sent.request_id}"
    assert stored.body_text == eml.body.rstrip("\n")
    assert stored.sent_at.replace(tzinfo=UTC) == START
    assert request.sent_at is not None and request.sent_at.replace(tzinfo=UTC) == START
    assert stored.sent_by == USER_ID
    assert stored.signer_name == "Marta Ferrante"
    assert stored.signer_title == "Analista SOC"
    assert stored.body_text.endswith(
        "Cordiali saluti,\nMarta Ferrante\nAnalista SOC\nmountainsSecurity S.r.l."
    )
    assert "Servizio validazione IOC" not in stored.body_text
    assert "Nota dell'analista:\nVisti nei log del firewall." in stored.body_text
    engine.dispose()


def test_defang_note_only_when_an_address_is_listed(tmp_path: Path) -> None:
    engine, factory = _database(tmp_path)

    with_ip, _ = _send(tmp_path, factory)
    only_sha, _ = _send(tmp_path, factory, indicator_text=NEW_SHA)

    with factory() as session:
        stored_with_ip = load_request_email(session, with_ip.request_id)
        stored_only_sha = load_request_email(session, only_sha.request_id)

    assert stored_with_ip is not None and stored_only_sha is not None
    assert DEFANG_NOTE in stored_with_ip.body_text
    assert DEFANG_NOTE not in stored_only_sha.body_text
    assert f"SHA-256 {NEW_SHA}" in stored_only_sha.body_text
    engine.dispose()


def test_failed_send_stores_no_email(tmp_path: Path) -> None:
    engine, factory = _database(tmp_path)
    unwritable = tmp_path / "logs" / "unwritable.jsonl"
    unwritable.mkdir(parents=True)

    with pytest.raises(AuditLoggingError):
        _send(tmp_path, factory, audit_path=unwritable)

    with factory() as session:
        assert session.get(ValidationRequest, "REQ-0007") is None
        assert load_request_email(session, "REQ-0007") is None
    engine.dispose()


def test_seed_records_the_email_of_every_sent_request(tmp_path: Path) -> None:
    engine, factory = _database(tmp_path)

    with factory() as session:
        requests = list(session.scalars(select(ValidationRequest).order_by(ValidationRequest.id)))
        emails = {
            request.id: load_request_email(session, request.id) for request in requests
        }

    analyst_names = {analyst.name for analyst in DEMO_ANALYSTS}
    assert len(analyst_names) >= 2

    for request in requests:
        email = emails[request.id]
        assert email is not None, request.id
        assert email.sender == COMPANY_SENDER
        assert email.subject == f"Richiesta di validazione IOC {request.id}"
        assert request.id in email.body_text
        assert email.signer_name in analyst_names
        assert email.signer_title == "Analista SOC"
        assert email.body_text.endswith(
            f"{email.signer_name}\nAnalista SOC\nmountainsSecurity S.r.l."
        )
        assert request.sent_at is not None
        assert email.sent_at == request.sent_at.replace(tzinfo=UTC)

    assert {email.signer_name for email in emails.values() if email} == analyst_names
    engine.dispose()


def _drop_email_table(path: Path) -> None:
    """Make the database look like one created before the table existed."""
    connection = sqlite3.connect(path)
    connection.execute(f"DROP TABLE {REQUEST_EMAIL_TABLE}")
    connection.commit()
    connection.close()


def test_read_only_reader_treats_a_missing_table_as_no_email(tmp_path: Path) -> None:
    engine, _factory = _database(tmp_path)
    engine.dispose()
    _drop_email_table(tmp_path / "ioc.db")

    readonly = create_readonly_sqlite_engine(str(tmp_path / "ioc.db"))

    with create_session_factory(readonly)() as session:
        assert load_request_email(session, "REQ-0001") is None
        # The session is still usable after the check.
        assert session.get(ValidationRequest, "REQ-0001") is not None
    readonly.dispose()


def test_schema_creation_adds_the_table_to_an_old_database(tmp_path: Path) -> None:
    engine, _factory = _database(tmp_path)
    engine.dispose()
    _drop_email_table(tmp_path / "ioc.db")

    engine = create_sqlite_engine(f"sqlite+pysqlite:///{(tmp_path / 'ioc.db').as_posix()}")
    create_database_schema(engine)

    assert inspect(engine).has_table(REQUEST_EMAIL_TABLE)

    with create_session_factory(engine)() as session:
        assert session.scalar(select(func.count()).select_from(ValidationRequest)) == 6
        assert session.scalar(select(func.count()).select_from(RequestEmail)) == 0
    engine.dispose()


def test_simulator_start_adds_the_table_to_an_old_demo_database(tmp_path: Path) -> None:
    from secure_ioc_agent.backend.operator_accounts import ConsoleKind
    from secure_ioc_agent.cli.run_console import build_console_app

    engine, _factory = _database(tmp_path)
    engine.dispose()
    _drop_email_table(tmp_path / "ioc.db")
    (tmp_path / "logs").mkdir()

    build_console_app(
        kind=ConsoleKind.SIMULATOR,
        database=str(tmp_path / "ioc.db"),
        auth_database=str(tmp_path / "auth.db"),
        log_directory=str(tmp_path / "logs"),
        port=8803,
        demo=True,
        mail_directory=str(tmp_path / "mail"),
    )

    engine = create_sqlite_engine(f"sqlite+pysqlite:///{(tmp_path / 'ioc.db').as_posix()}")
    assert inspect(engine).has_table(REQUEST_EMAIL_TABLE)
    engine.dispose()
