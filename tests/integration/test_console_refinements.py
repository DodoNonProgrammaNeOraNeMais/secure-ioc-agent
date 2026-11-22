"""Refinements after the trial with the demo database.

Specific messages for an incomplete decision, ready-to-copy agent
command, customer tabs, customer message in the operator console,
verification code, line numbers of console audit events and the warning
of the terminal confirmation on a plan that cannot be applied.
"""

import html
import re
from pathlib import Path
from typing import Any

import pytest
from console_helpers import (
    OPERATOR_ID,
    OPERATOR_ORIGIN,
    OPERATOR_PASSWORD,
    ConsoleEnvironment,
    create_console_environment,
    log_in,
    make_client,
)
from markupsafe import escape
from starlette.testclient import TestClient
from test_analyst_console_web import audit_line, write_run
from test_analyst_console_web import prepared as analyst_prepared
from test_operator_console_web import (
    PLAN_ID,
    SHA256_VALUE,
    decision_form,
    rejection_reasons,
    seed_plan,
    submit,
)
from test_operator_console_web import prepared as operator_prepared

from secure_ioc_agent.backend.decision_plans import (
    DecisionPlan,
    DecisionPlanStatus,
)
from secure_ioc_agent.backend.models import Customer, CustomerStatus, ReceivedMessage
from secure_ioc_agent.backend.operator_accounts import ConsoleKind
from secure_ioc_agent.cli import run_console
from secure_ioc_agent.cli.run_agent import agent_run_id
from secure_ioc_agent.harness.plan_confirmation_context import (
    create_plan_confirmation_context,
)
from secure_ioc_agent.web.audit_reader import RUN_ID_PATTERN
from secure_ioc_agent.web.operator_app import (
    MESSAGE_INVALID_HASH_SUFFIX,
    MESSAGE_MISSING_DECISION,
    MESSAGE_MISSING_VERIFICATION,
    MESSAGE_REAUTH,
    create_operator_app,
)
from secure_ioc_agent.web.settings import ConsoleSettings

DATA_NOTE = "caratteri di controllo e bidirezionali neutralizzati"
_TERMINAL_PATTERN = re.compile(r'<pre class="terminal">(.*?)</pre>', re.DOTALL)


# 1. Specific messages for an incomplete decision


@pytest.mark.parametrize(
    ("changes", "reason", "message"),
    [
        ({"verified": ""}, "MISSING_VERIFICATION", MESSAGE_MISSING_VERIFICATION),
        ({"hash_suffix": ""}, "INVALID_HASH_SUFFIX", MESSAGE_INVALID_HASH_SUFFIX),
        ({"hash_suffix": "1234567"}, "INVALID_HASH_SUFFIX", MESSAGE_INVALID_HASH_SUFFIX),
        ({"hash_suffix": "zzzzzzzz"}, "INVALID_HASH_SUFFIX", MESSAGE_INVALID_HASH_SUFFIX),
        ({"decision": ""}, "MISSING_DECISION", MESSAGE_MISSING_DECISION),
    ],
)
def test_incomplete_decision_gets_a_specific_message(
    tmp_path: Path,
    changes: dict[str, str],
    reason: str,
    message: str,
) -> None:
    environment, client, _ = operator_prepared(tmp_path)
    form = decision_form(client)
    form.update(changes)

    response = submit(client, form)

    assert response.status_code == 400
    assert str(escape(message)) in response.text
    assert "servono la scelta" not in response.text
    assert rejection_reasons(environment) == [reason]


def test_form_checks_still_come_before_the_password(tmp_path: Path) -> None:
    environment, client, _ = operator_prepared(tmp_path)
    form = decision_form(client, password="sbagliata", verified=False)

    response = submit(client, form)

    assert str(escape(MESSAGE_MISSING_VERIFICATION)) in response.text
    assert rejection_reasons(environment) == ["MISSING_VERIFICATION"]

    response = submit(client, decision_form(client, password="sbagliata"))

    assert response.status_code == 403
    assert str(escape(MESSAGE_REAUTH)) in response.text
    assert rejection_reasons(environment)[-1] == "PASSWORD_CHECK_FAILED"


# 2. Ready-to-copy agent command


def operator_app_with_paths(
    environment: ConsoleEnvironment,
    database: str,
    log_directory: str,
) -> TestClient:
    app = create_operator_app(
        settings=ConsoleSettings(kind=ConsoleKind.OPERATOR, port=8802),
        auth_session_factory=environment.auth_session_factory,
        data_session_factory=environment.data_session_factory,
        audit_log=environment.audit_log(ConsoleKind.OPERATOR),
        clock=environment.clock,
        agent_database=database,
        agent_log_directory=log_directory,
    )
    client = make_client(app, OPERATOR_ORIGIN)
    log_in(client, OPERATOR_ORIGIN, OPERATOR_ID, OPERATOR_PASSWORD)
    return client


def approved_outcome(
    tmp_path: Path,
    database: str,
    log_directory: str,
) -> tuple[str, str, str]:
    environment = create_console_environment(tmp_path)
    payload_hash = seed_plan(environment)
    client = operator_app_with_paths(environment, database, log_directory)
    environment.clock.advance(minutes=4, seconds=7)

    assert submit(client, decision_form(client)).status_code == 303

    outcome = client.get(f"/plans/{PLAN_ID}/outcome").text
    match = re.search(r"APR-[0-9A-F]{16}", outcome)
    assert match is not None
    return outcome, payload_hash, match.group(0)


def test_outcome_shows_a_ready_command_with_the_console_paths(
    tmp_path: Path,
) -> None:
    outcome, payload_hash, approval_id = approved_outcome(
        tmp_path,
        database=r"data\secure-ioc-agent.db",
        log_directory="logs",
    )
    match = _TERMINAL_PATTERN.search(outcome)

    assert match is not None
    assert html.unescape(match.group(1)) == "\n".join(
        [
            "python -m secure_ioc_agent.cli.run_agent `",
            r"  --database 'data\secure-ioc-agent.db' `",
            r"  --audit-log 'logs\agent-PLAN-0001-180407.jsonl' `",
            "  --run-id AGENT-PLAN-0001-180407 `",
            (
                f'  --request "Applica il piano {PLAN_ID} con l\'approval '
                f'{approval_id} e hash {payload_hash}"'
            ),
        ]
    )
    assert "&lt;" not in match.group(1)
    assert "Eseguire il comando entro il tempo indicato." in outcome
    assert "SECURE_IOC_QWEN" not in outcome
    assert "<button" not in outcome.split("<main", 1)[1]
    assert "<script" not in outcome.lower()


def test_generated_run_id_is_accepted_by_run_agent(tmp_path: Path) -> None:
    outcome, _, _ = approved_outcome(tmp_path, "ioc.db", "logs")
    match = re.search(r"--run-id (\S+) `", html.unescape(outcome))

    assert match is not None

    run_id = match.group(1)

    assert agent_run_id(run_id) == run_id
    assert RUN_ID_PATTERN.fullmatch(run_id) is not None
    assert not run_id.upper().startswith(("CONSOLE-", "CLI-"))


def test_command_paths_are_quoted_as_powershell_literals(
    tmp_path: Path,
) -> None:
    outcome, _, _ = approved_outcome(
        tmp_path,
        database="C:\\dati\\l'archivio $env:X `n\u2019\\ioc.db",
        log_directory="D:\\log di prova\\",
    )
    text = html.unescape(outcome)

    assert (
        "  --database 'C:\\dati\\l''archivio $env:X `n\u2019\u2019\\ioc.db' `"
        in text
    )
    assert (
        "  --audit-log 'D:\\log di prova\\agent-PLAN-0001-180407.jsonl' `"
        in text
    )


def test_run_console_passes_its_own_paths_to_the_operator_console(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    environment = create_console_environment(tmp_path)
    captured: dict[str, Any] = {}

    def fake_operator_app(**kwargs: Any) -> object:
        captured.update(kwargs)
        return object()

    monkeypatch.setattr(run_console, "create_operator_app", fake_operator_app)
    run_console.build_console_app(
        kind=ConsoleKind.OPERATOR,
        database=str(environment.database_path),
        auth_database=str(tmp_path / "auth.db"),
        log_directory=str(environment.log_directory),
        port=8802,
    )

    assert captured["agent_database"] == str(environment.database_path)
    assert captured["agent_log_directory"] == str(environment.log_directory)


# 3. Customer tabs instead of the drop-down list


def test_lists_use_one_link_per_customer(tmp_path: Path) -> None:
    environment, client = analyst_prepared(tmp_path)

    with environment.data_session_factory() as session:
        session.add(
            Customer(
                id="CUS-0002",
                name="Seconda S.p.A.",
                status=CustomerStatus.ACTIVE,
            )
        )
        session.commit()

    text = client.get("/lists", params={"customer": "CUS-0002"}).text

    assert "<select" not in text
    assert ">Mostra</button>" not in text
    assert re.search(
        r'<a class="tab" href="/lists\?customer=CUS-0002" aria-current="page">',
        text,
    )
    assert re.search(
        r'<a class="tab" href="/lists\?customer=CUS-0001">',
        text,
    )
    assert text.count('aria-current="page"') == 2  # navigation and tab
    assert '<input type="hidden" name="customer" value="CUS-0002">' in text
    assert "Nessuna voce in blocklist per questo cliente." in text

    searched = client.get(
        "/lists",
        params={"customer": "CUS-0001", "q": "203.0"},
    ).text

    assert '<form method="get" action="/lists"' in searched
    assert "203.0.113.18" in searched.split("<section", 1)[1]


# 4. Customer message in the operator console


def test_plan_detail_shows_the_linked_message_and_citations(
    tmp_path: Path,
) -> None:
    environment, client, _ = operator_prepared(tmp_path)

    with environment.data_session_factory() as session:
        message = session.get(ReceivedMessage, "MSG-0001")
        assert message is not None
        # After the plan was created, the stored text loses the hash and
        # gains a bidirectional override: the page must say so.
        message.body_text = "Bloccare 203[.]0.113.18 \u202e<b>subito</b>"
        session.commit()

    text = client.get(f"/plans/{PLAN_ID}").text

    assert "Risposta del cliente · MSG-0001" in text
    assert "security@cliente.example" in text
    assert ">autorizzato</span>" in text
    assert "Risposta alla richiesta REQ-0001" in text
    assert "16/11/2026 16:00 UTC" in text
    assert "\u202e" not in text
    assert "\\u202e&lt;b&gt;subito&lt;/b&gt;" in text
    assert "<b>" not in text

    rows = text.split("<tbody>", 1)[1].split("</tbody>", 1)[0].split("<tr>")[1:]
    ipv4_row = next(row for row in rows if "203.0.113.18" in row)
    sha_row = next(row for row in rows if SHA256_VALUE in row)

    assert ">BLOCK</span>" in ipv4_row
    assert ">citato</span>" in ipv4_row
    assert ">REVIEW</span>" in sha_row
    assert ">non citato</span>" in sha_row


# 5. Texts


def test_data_note_is_not_shown(tmp_path: Path) -> None:
    # The note explained an internal control: the consoles no longer
    # print it (phase 1 of DOCKER 02, texts of a product in use).
    _, operator, _ = operator_prepared(subdirectory(tmp_path, "operatore"))
    _, analyst = analyst_prepared(subdirectory(tmp_path, "analista"))

    assert operator.get(f"/plans/{PLAN_ID}").text.count(DATA_NOTE) == 0

    request_page = analyst.get("/requests/REQ-0001").text

    assert request_page.count("Mittente</div>") == 2  # two messages
    assert request_page.count(DATA_NOTE) == 0


def test_sender_gets_a_wide_cell(tmp_path: Path) -> None:
    _, operator, _ = operator_prepared(subdirectory(tmp_path, "operatore"))
    _, analyst = analyst_prepared(subdirectory(tmp_path, "analista"))

    wide = '<div class="fact-wide"><div class="fact-label">Mittente</div>'

    assert wide in operator.get(f"/plans/{PLAN_ID}").text
    assert analyst.get("/requests/REQ-0001").text.count(wide) == 2


# 6. Line numbers for the console runs


def test_console_events_show_their_line_not_step_zero(tmp_path: Path) -> None:
    environment, client = analyst_prepared(tmp_path)
    write_run(
        environment,
        "console-operator.jsonl",
        [
            audit_line("CONSOLE-OPERATOR", "LOGIN_SUCCEEDED", minute=1),
            "",
            audit_line("CONSOLE-OPERATOR", "PLAN_DECISION_RECORDED", minute=2),
        ],
    )

    console = client.get("/audit", params={"run": "CONSOLE-OPERATOR"}).text

    assert '<span class="mono">riga 1</span>' in console
    assert '<span class="mono">riga 3</span>' in console
    assert "#0" not in console

    agent = client.get("/audit", params={"run": "RUN-ONE"}).text

    assert '<span class="mono">#1</span>' in agent
    assert "riga " not in agent


# 7. Verification code


def test_plan_detail_shows_the_verification_code(tmp_path: Path) -> None:
    _, client, payload_hash = operator_prepared(tmp_path)

    text = client.get(f"/plans/{PLAN_ID}").text

    assert (
        f'<span class="verify-code-value">{payload_hash[-8:]}</span>' in text
    )
    assert "Codice di verifica" in text
    assert '<label for="hash_suffix">Ricopia il codice di verifica</label>' in text
    assert "Ultimi 8 caratteri" not in text

    technical = text.split("<summary>Dettagli tecnici</summary>", 1)

    # Before the technical details the full hash is only in the hidden
    # field that detects a plan changed after being shown.
    visible = technical[0].replace(
        f'name="displayed_hash" value="{payload_hash}"',
        "",
    )

    assert len(technical) == 2
    assert "SHA-256 del piano" in technical[1]
    assert payload_hash[:-8] in technical[1]
    assert payload_hash[:-8] not in visible
    assert "Payload canonico" in technical[1]


def test_analyst_calls_it_the_plan_sha256(tmp_path: Path) -> None:
    _, client = analyst_prepared(tmp_path)

    text = client.get("/requests/REQ-0001").text

    assert "SHA-256 del piano" in text
    assert "Hash SHA-256 del payload" not in text


# 10. Terminal confirmation on a plan that cannot be applied


@pytest.mark.parametrize(
    "status",
    [
        DecisionPlanStatus.APPLIED,
        DecisionPlanStatus.AWAITING_APPROVAL,
        DecisionPlanStatus.DENIED,
        DecisionPlanStatus.EXPIRED,
        DecisionPlanStatus.FAILED,
    ],
)
def test_confirmation_warns_when_the_plan_is_not_approved(
    tmp_path: Path,
    status: DecisionPlanStatus,
) -> None:
    environment = create_console_environment(tmp_path)
    payload_hash = seed_plan(environment)
    set_plan_status(environment, status)
    describe = create_plan_confirmation_context(environment.data_session_factory)

    lines = describe(
        "apply_approved_decision_plan",
        {"plan_id": PLAN_ID, "approved_payload_hash": payload_hash},
    )

    assert (
        f"ATTENZIONE: il piano è in stato {status.value}: "
        "il server rifiuterà l'applicazione."
    ) in lines
    assert "Operazioni che verranno applicate:" not in lines
    assert "Operazioni del piano (non applicabili):" in lines
    assert f"SHA-256 del piano: {payload_hash}" in lines


def test_confirmation_of_an_approved_plan_lists_the_operations(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    payload_hash = seed_plan(environment)
    set_plan_status(environment, DecisionPlanStatus.APPROVED)
    describe = create_plan_confirmation_context(environment.data_session_factory)

    lines = describe(
        "apply_approved_decision_plan",
        {"plan_id": PLAN_ID, "approved_payload_hash": payload_hash},
    )

    assert "Operazioni che verranno applicate:" in lines
    assert not any(line.startswith("ATTENZIONE") for line in lines)
    assert any("203.0.113.18" in line for line in lines)


def test_confirmation_of_plan_creation_says_the_server_assigns_the_id(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    describe = create_plan_confirmation_context(environment.data_session_factory)

    lines = describe(
        "create_decision_plan",
        {"message_id": "MSG-0001", "request_id": "REQ-0001", "decisions": []},
    )

    assert tuple(lines) == (
        "ID del piano: assegnato dal server alla creazione.",
    )


def test_confirmation_of_plan_creation_warns_about_a_model_plan_id(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    describe = create_plan_confirmation_context(environment.data_session_factory)

    lines = describe(
        "create_decision_plan",
        {"plan_id": "PLAN-0001", "message_id": "MSG-0001"},
    )

    assert "ID del piano: assegnato dal server alla creazione." in lines
    assert (
        "ATTENZIONE: il modello ha indicato un plan_id: il server "
        "rifiuterà la chiamata."
    ) in lines


def subdirectory(tmp_path: Path, name: str) -> Path:
    path = tmp_path / name
    path.mkdir()
    return path


def set_plan_status(
    environment: ConsoleEnvironment,
    status: DecisionPlanStatus,
) -> None:
    with environment.data_session_factory() as session:
        plan = session.get(DecisionPlan, PLAN_ID)
        assert plan is not None
        plan.status = status
        session.commit()

