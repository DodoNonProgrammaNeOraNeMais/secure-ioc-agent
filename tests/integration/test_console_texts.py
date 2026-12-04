"""Help texts of the consoles: short, no explanation of internal controls.

The pages must read like a product in use. Texts about how the checks
work belong to the report; states, errors and warnings about real
problems stay.
"""

from pathlib import Path

import pytest
from console_helpers import (
    ANALYST_ID,
    ANALYST_ORIGIN,
    ANALYST_PASSWORD,
    OPERATOR_ID,
    OPERATOR_ORIGIN,
    OPERATOR_PASSWORD,
    ConsoleEnvironment,
    create_console_environment,
    csrf_from,
    log_in,
    make_client,
    post_form,
)
from starlette.testclient import TestClient

from secure_ioc_agent.backend.operator_accounts import ConsoleKind
from secure_ioc_agent.cli.run_console import build_console_app
from secure_ioc_agent.cli.seed_console_demo import seed_console_demo_database
from secure_ioc_agent.demo.console_demo_data import PLAN_AWAITING_PARTIAL
from secure_ioc_agent.web.operator_app import duration_text

SIMULATOR_ORIGIN = "http://127.0.0.1:8803"

REMOVED = (
    "Testi del cliente mostrati come dati",
    "Questa console è in sola lettura",
    "come registrati nel database: sono quelli che leggono",
    "dati non fidati",
    "input non fidato",
    "come un vero gateway di posta",
    "stesso validatore del sistema",
    "il server rilegge comunque tutto",
    "i file .eml sono in",
    "Account locali creati da riga di comando",
    "Prima di eseguirlo",
    "Operazioni lette dal database, non dichiarate dal modello",
    "nessun tool MCP passa da qui",
    "calcolati dal server",
    "Eventi registrati dall&#39;harness",
    "Eventi registrati dall'harness",
    "locale 127.0.0.1",
    "Il modello locale recita il cliente",
    "Righe non valide ignorate: 0",
)


def _environment(tmp_path: Path) -> ConsoleEnvironment:
    environment = create_console_environment(tmp_path)
    seed_console_demo_database(environment.data_session_factory, clock=environment.clock)
    return environment


def _logged(app, origin: str, user: str, password: str) -> TestClient:  # type: ignore[no-untyped-def]
    client = make_client(app, origin)
    assert log_in(client, origin, user, password).status_code == 303
    return client


def _simulator(environment: ConsoleEnvironment) -> TestClient:
    app, _ = build_console_app(
        kind=ConsoleKind.SIMULATOR,
        database=str(environment.database_path),
        auth_database=str(environment.tmp_path / "auth.db"),
        log_directory=str(environment.log_directory),
        port=8803,
        demo=True,
        mail_directory=str(environment.tmp_path / "mail"),
    )
    return _logged(app, SIMULATOR_ORIGIN, ANALYST_ID, ANALYST_PASSWORD)


@pytest.fixture
def pages(tmp_path: Path) -> dict[str, str]:
    environment = _environment(tmp_path)
    analyst = _logged(environment.analyst_app(), ANALYST_ORIGIN, ANALYST_ID, ANALYST_PASSWORD)
    operator = _logged(environment.operator_app(), OPERATOR_ORIGIN, OPERATOR_ID, OPERATOR_PASSWORD)
    simulator = _simulator(environment)
    texts = {
        "login": make_client(environment.analyst_app(), ANALYST_ORIGIN).get("/login").text,
        "overview": analyst.get("/").text,
        "requests": analyst.get("/requests").text,
        "request": analyst.get("/requests/REQ-0003").text,
        "lists": analyst.get("/lists").text,
        "audit": analyst.get("/audit").text,
        "plans": operator.get("/").text,
        "plan": operator.get(f"/plans/{PLAN_AWAITING_PARTIAL}").text,
        "new_request": simulator.get("/").text,
        "mail": simulator.get("/posta").text,
        "reply": simulator.get("/risposta").text,
        "closed_reply": simulator.get("/risposta?richiesta=REQ-0001").text,
    }
    page = operator.get(f"/plans/{PLAN_AWAITING_PARTIAL}")
    hash_value = page.text.split('name="displayed_hash" value="', 1)[1][:64]
    decided = post_form(
        operator,
        f"/plans/{PLAN_AWAITING_PARTIAL}/decision",
        {
            "csrf_token": csrf_from(page),
            "displayed_hash": hash_value,
            "hash_suffix": hash_value[-8:],
            "password": OPERATOR_PASSWORD,
            "verified": "on",
            "decision": "APPROVA",
        },
        OPERATOR_ORIGIN,
    )
    assert decided.status_code == 303
    texts["outcome"] = operator.get(decided.headers["location"]).text
    return texts


def test_removed_texts_are_gone(pages: dict[str, str]) -> None:
    for name, text in pages.items():
        for phrase in REMOVED:
            assert phrase not in text, (name, phrase)


def test_short_texts(pages: dict[str, str]) -> None:
    assert "La sessione scade dopo 15 minuti di inattività." in pages["login"]
    assert "L&#39;approvazione vale 5 minuti e può essere usata una sola volta." in pages[
        "plan"
    ] or "L'approvazione vale 5 minuti e può essere usata una sola volta." in pages["plan"]
    assert "Eseguire il comando entro il tempo indicato." in pages["outcome"]
    assert "Solo indirizzi IPv4 e hash SHA-256." in pages["new_request"]
    assert "I piani si approvano nella console operatore." in pages["request"]
    assert "Deve essere quello caricato in Unsloth Studio." in pages["reply"]


def test_simulator_shows_a_closed_request_and_no_reply_form(pages: dict[str, str]) -> None:
    text = pages["closed_reply"]

    assert "Richiesta REQ-0001 chiusa: non accetta altre risposte." in text
    assert 'name="richiesta" value="REQ-0001"' not in text


@pytest.mark.parametrize(
    ("seconds", "expected"),
    [(300, "5 minuti"), (60, "1 minuto"), (90, "90 secondi"), (1, "1 secondo")],
)
def test_duration_text(seconds: int, expected: str) -> None:
    assert duration_text(seconds) == expected
