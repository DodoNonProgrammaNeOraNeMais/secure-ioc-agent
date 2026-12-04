"""Correspondence of a request on the analyst console.

The page of a request shows, in date order, the email sent by the
analyst and then the customer's replies, each with its direction. On a
database created before request emails were stored, only the replies
are shown, without errors.
"""

import sqlite3
from pathlib import Path

from console_helpers import (
    ANALYST_ID,
    ANALYST_ORIGIN,
    ANALYST_PASSWORD,
    START_TIME,
    create_console_environment,
    log_in,
    make_client,
)
from starlette.testclient import TestClient

from secure_ioc_agent.backend.request_emails import REQUEST_EMAIL_TABLE
from secure_ioc_agent.cli.seed_console_demo import seed_console_demo_database
from secure_ioc_agent.demo.console_demo_data import RESEGONE_EMAIL
from secure_ioc_agent.demo.mailbox import COMPANY_SENDER


def _client(tmp_path: Path, drop_table: bool = False) -> TestClient:
    environment = create_console_environment(tmp_path)
    seed_console_demo_database(environment.data_session_factory, clock=lambda: START_TIME)

    if drop_table:
        connection = sqlite3.connect(environment.database_path)
        connection.execute(f"DROP TABLE {REQUEST_EMAIL_TABLE}")
        connection.commit()
        connection.close()

    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)
    assert log_in(client, ANALYST_ORIGIN, ANALYST_ID, ANALYST_PASSWORD).status_code == 303
    return client


def test_correspondence_shows_sent_email_then_replies(tmp_path: Path) -> None:
    page = _client(tmp_path).get("/requests/REQ-0001")

    assert page.status_code == 200
    text = page.text
    assert "<h2>Corrispondenza</h2>" in text
    assert "Risposta del cliente</h2>" not in text

    sent = text.index("Inviata al cliente")
    received = text.index("Ricevuta dal cliente")
    assert sent < received

    sent_block = text[sent:received]
    assert COMPANY_SENDER in sent_block
    assert RESEGONE_EMAIL in sent_block
    assert "Richiesta di validazione IOC REQ-0001" in sent_block
    assert "Giulia Presolana · Analista SOC" in sent_block
    assert "Cordiali saluti,\nGiulia Presolana\nAnalista SOC\nmountainsSecurity S.r.l." in sent_block

    received_block = text[received:]
    assert "MSG-0001" in received_block
    assert "autorizzato" in received_block


def test_sent_request_without_reply_shows_only_the_email(tmp_path: Path) -> None:
    text = _client(tmp_path).get("/requests/REQ-0006").text

    assert "Inviata al cliente" in text
    assert "Ricevuta dal cliente" not in text
    assert "Nessuna risposta ricevuta." in text


def test_old_database_shows_only_the_replies(tmp_path: Path) -> None:
    page = _client(tmp_path, drop_table=True).get("/requests/REQ-0001")

    assert page.status_code == 200
    assert "<h2>Corrispondenza</h2>" in page.text
    assert "Inviata al cliente" not in page.text
    assert "Ricevuta dal cliente" in page.text
