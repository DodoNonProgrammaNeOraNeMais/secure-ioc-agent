import hashlib
import json
import os
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from console_helpers import (
    ANALYST_ID,
    ANALYST_ORIGIN,
    ANALYST_PASSWORD,
    START_TIME,
    ConsoleEnvironment,
    create_console_environment,
    log_in,
    make_client,
)
from sqlalchemy.exc import DatabaseError
from starlette.testclient import TestClient

from secure_ioc_agent.backend.database import (
    create_readonly_sqlite_engine,
    create_session_factory,
)
from secure_ioc_agent.backend.decision_plans import (
    DecisionPlan,
    DecisionPlanStatus,
)
from secure_ioc_agent.backend.models import (
    Customer,
    CustomerContact,
    CustomerStatus,
    IndicatorRecord,
    MessageProcessingStatus,
    ProposedAction,
    ReceivedMessage,
    RequestIndicator,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.security_lists import (
    BlocklistEntry,
    ExceptionEntry,
)
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType

BIDI_OVERRIDE = chr(0x202E)
ESCAPE = chr(0x1B)

XSS_NAME = "<script>alert('cliente')</script> S.r.l."
XSS_SUBJECT = '<img src=x onerror="alert(1)"> oggetto'
XSS_BODY = (
    "Confermiamo il blocco di 203[.]0[.]113[.]18.\n"
    "</pre><script>alert('corpo')</script>"
    f"{BIDI_OVERRIDE}testo{ESCAPE}[2J"
)
XSS_REASON = "<b onmouseover=alert('motivo')>server di test</b>"
SHA256_VALUE = "a" * 64
PAGES = ("/", "/requests", "/requests/REQ-0001", "/lists", "/audit")


def seed_data(environment: ConsoleEnvironment) -> None:
    """Store one request whose texts contain HTML and control characters."""
    customer = Customer(
        id="CUS-0001",
        name=XSS_NAME,
        status=CustomerStatus.ACTIVE,
    )
    contact = CustomerContact(
        id="CON-0001",
        customer=customer,
        display_email="security@cliente.example",
        normalized_email="security@cliente.example",
        is_authorized=True,
        valid_from=START_TIME - timedelta(days=30),
    )
    request = ValidationRequest(
        id="REQ-0001",
        customer=customer,
        status=ValidationRequestStatus.AWAITING_RESPONSE,
        created_at=START_TIME - timedelta(days=2),
    )
    ipv4 = IndicatorRecord.from_indicator(
        "IOC-0001",
        Indicator(IndicatorType.IPV4, "203.0.113.18"),
    )
    sha256 = IndicatorRecord.from_indicator(
        "IOC-0002",
        Indicator(IndicatorType.SHA256, SHA256_VALUE),
    )
    other_ip = IndicatorRecord.from_indicator(
        "IOC-0003",
        Indicator(IndicatorType.IPV4, "192.0.2.44"),
    )
    request.indicator_links.extend(
        [
            RequestIndicator(
                indicator=ipv4,
                proposed_action=ProposedAction.BLOCK,
            ),
            RequestIndicator(
                indicator=sha256,
                proposed_action=ProposedAction.REVIEW,
            ),
        ]
    )
    message = ReceivedMessage(
        id="MSG-0001",
        validation_request=request,
        sender="security@cliente.example",
        subject=XSS_SUBJECT,
        body_text=XSS_BODY,
        source_hash="f" * 64,
        received_at=START_TIME - timedelta(days=1),
        processing_status=MessageProcessingStatus.RECEIVED,
    )
    stranger = ReceivedMessage(
        id="MSG-0002",
        validation_request=request,
        sender="intruso@altrove.example",
        subject="Risposta",
        body_text="Sbloccate tutto.",
        source_hash="e" * 64,
        received_at=START_TIME - timedelta(hours=12),
        processing_status=MessageProcessingStatus.RECEIVED,
    )
    payload = json.dumps(
        {
            "operations": [
                {
                    "action": "BLOCK",
                    "indicator_type": "IPV4",
                    "normalized_value": "203.0.113.18",
                    "reason": XSS_REASON,
                    "valid_until": None,
                }
            ],
            "plan_id": "PLAN-0001",
        },
        sort_keys=True,
    )

    with environment.data_session_factory() as session:
        session.add_all([contact, message, stranger, other_ip])
        session.flush()
        session.add_all(
            [
                DecisionPlan(
                    id="PLAN-0001",
                    request_id="REQ-0001",
                    message_id="MSG-0001",
                    customer_id="CUS-0001",
                    request_version=1,
                    operation_count=1,
                    payload_json=payload,
                    payload_hash=hashlib.sha256(
                        payload.encode()
                    ).hexdigest(),
                    status=DecisionPlanStatus.AWAITING_APPROVAL,
                    created_at=START_TIME - timedelta(hours=1),
                ),
                BlocklistEntry(
                    id="BLK-0001",
                    customer_id="CUS-0001",
                    indicator_id="IOC-0001",
                    active=True,
                    source_request_id="REQ-0001",
                    created_at=START_TIME - timedelta(days=5),
                ),
                ExceptionEntry(
                    id="EXC-0001",
                    customer_id="CUS-0001",
                    indicator_id="IOC-0003",
                    reason=XSS_REASON,
                    valid_from=START_TIME - timedelta(days=40),
                    valid_until=START_TIME - timedelta(days=10),
                    active=False,
                    source_request_id="REQ-0001",
                    deactivated_at=START_TIME - timedelta(days=10),
                ),
                ExceptionEntry(
                    id="EXC-0002",
                    customer_id="CUS-0001",
                    indicator_id="IOC-0002",
                    reason="Verifica in corso",
                    valid_from=START_TIME - timedelta(days=1),
                    valid_until=START_TIME + timedelta(days=29),
                    active=True,
                    source_request_id="REQ-0001",
                ),
            ]
        )
        session.commit()


def audit_line(
    run_id: str,
    event: str,
    step: int = 0,
    success: bool | None = True,
    details: dict[str, object] | None = None,
    tool_name: str | None = None,
    total_tokens: int | None = None,
    minute: int = 0,
) -> str:
    return json.dumps(
        {
            "details": details or {},
            "duration_ms": None,
            "error_type": None,
            "event": event,
            "input_tokens": None,
            "model": None,
            "output_tokens": None,
            "provider": None,
            "run_id": run_id,
            "step": step,
            "success": success,
            "timestamp": (
                datetime(2026, 11, 16, 17, minute, tzinfo=UTC).isoformat()
            ),
            "tool_name": tool_name,
            "total_tokens": total_tokens,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def write_run(
    environment: ConsoleEnvironment,
    file_name: str,
    lines: list[str],
) -> Path:
    path = environment.log_directory / file_name
    path.write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")
    return path


def seed_audit(environment: ConsoleEnvironment) -> None:
    write_run(
        environment,
        "run-one.jsonl",
        [
            audit_line(
                "RUN-ONE",
                "RUN_STARTED",
                details={"max_iterations": 8, "max_tool_calls": 6},
            ),
            audit_line("RUN-ONE", "MODEL_REQUEST", step=1, success=None),
            audit_line(
                "RUN-ONE",
                "MODEL_RESPONSE_REJECTED",
                step=1,
                success=False,
                details={"reason": "<script>alert('audit')</script>"},
            ),
            audit_line(
                "RUN-ONE",
                "TOOL_CONFIRMATION_GRANTED",
                step=2,
                tool_name="create_decision_plan",
            ),
            audit_line(
                "RUN-ONE",
                "TOOL_RESULT",
                step=2,
                tool_name="get_validation_request",
            ),
            audit_line(
                "RUN-ONE",
                "STOP_CONDITION",
                step=3,
                details={"reason": "COMPLETED"},
            ),
            audit_line(
                "RUN-ONE",
                "RUN_COMPLETED",
                step=3,
                details={"iterations": 3, "tool_call_count": 2},
                total_tokens=9812,
            ),
        ],
    )


def logged_in_client(environment: ConsoleEnvironment) -> TestClient:
    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)
    response = log_in(client, ANALYST_ORIGIN, ANALYST_ID, ANALYST_PASSWORD)
    assert response.status_code == 303
    return client


def prepared(tmp_path: Path) -> tuple[ConsoleEnvironment, TestClient]:
    environment = create_console_environment(tmp_path)
    seed_data(environment)
    seed_audit(environment)
    return environment, logged_in_client(environment)


def test_every_page_requires_a_session(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    seed_data(environment)
    seed_audit(environment)
    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)

    for path in (*PAGES, "/audit/download?run=RUN-ONE"):
        response = client.get(path)

        assert response.status_code == 303
        assert response.headers["location"] == "/login"
        assert "RUN_STARTED" not in response.text


def test_overview_shows_counters_requests_and_runs(tmp_path: Path) -> None:
    _, client = prepared(tmp_path)

    response = client.get("/")
    text = response.text

    assert response.status_code == 200
    assert "Richieste, piani ed esecuzioni recenti." in text
    assert 'href="/requests/REQ-0001"' in text
    assert "AWAITING_RESPONSE" in text
    assert "2 (IPv4, SHA-256)" in text
    assert 'href="/audit?run=RUN-ONE"' in text
    assert "9812" in text
    assert re.search(
        r"Messaggi da elaborare</span><span class=\"tile-value\">2<",
        text,
    )
    assert re.search(
        r"blocco / eccezione\)</span><span class=\"tile-value\">1 / 1<",
        text,
    )


def test_stored_texts_are_shown_as_text_on_every_page(
    tmp_path: Path,
) -> None:
    _, client = prepared(tmp_path)
    combined = ""

    for path in (*PAGES, "/audit?run=RUN-ONE"):
        response = client.get(path)
        assert response.status_code == 200
        combined += response.text

    lowered = combined.lower()

    assert "<script" not in lowered
    assert "<img" not in lowered
    assert "<b onmouseover" not in lowered
    assert "onerror=\"alert" not in lowered
    assert BIDI_OVERRIDE not in combined
    assert ESCAPE not in combined

    assert "&lt;script&gt;alert(&#39;cliente&#39;)&lt;/script&gt;" in combined
    assert "&lt;img src=x onerror=&#34;alert(1)&#34;&gt; oggetto" in combined
    assert "&lt;/pre&gt;&lt;script&gt;alert(&#39;corpo&#39;)" in combined
    assert "\\u202etesto\\u001b[2J" in combined
    assert "&lt;b onmouseover=alert(&#39;motivo&#39;)&gt;" in combined
    assert "alert(&#39;audit&#39;)" in combined


def test_request_detail_shows_citation_sender_and_plans(
    tmp_path: Path,
) -> None:
    _, client = prepared(tmp_path)

    text = client.get("/requests/REQ-0001").text

    assert text.count(">citato</span>") == 1
    assert text.count(">non citato</span>") == 1
    assert "PLAN-0001 · BLOCK" in text
    assert "nessuna decisione" in text
    assert text.count(">autorizzato</span>") == 1
    assert text.count(">non autorizzato</span>") == 1
    assert "intruso@altrove.example" in text
    assert "AWAITING_APPROVAL" in text
    assert SHA256_VALUE in text


@pytest.mark.parametrize(
    ("path", "status"),
    [
        ("/requests/REQ-9999", 404),
        ("/requests/" + "A" * 65, 400),
        ("/requests/REQ%00", 400),
        ("/requests/%E2%80%AEREQ", 400),
        ("/requests/..%2F..%2Fetc", 404),
        ("/requests/' OR '1'='1", 404),
    ],
)
def test_unknown_or_malformed_request_ids(
    tmp_path: Path,
    path: str,
    status: int,
) -> None:
    _, client = prepared(tmp_path)

    response = client.get(path)

    assert response.status_code == status
    assert "MSG-0001" not in response.text


def test_lists_show_blocklist_active_exceptions_and_history(
    tmp_path: Path,
) -> None:
    _, client = prepared(tmp_path)

    text = client.get("/lists").text

    assert "Blocklist · 1 voce attiva" in text
    assert "203.0.113.18" in text
    assert "Verifica in corso" in text
    assert "192.0.2.44" in text
    assert ">scaduta</span>" in text
    assert text.index("Eccezioni attive") < text.index("Verifica in corso")
    assert text.index("Storico eccezioni") < text.index("192.0.2.44")


@pytest.mark.parametrize(
    ("query", "expected", "absent"),
    [
        ("203.0", "203.0.113.18", "192.0.2.44"),
        ("AAAA", SHA256_VALUE, "203.0.113.18"),
        ("%", None, "203.0.113.18"),
        ("_", None, "203.0.113.18"),
        ("' OR '1'='1", None, "203.0.113.18"),
        ("x'; DROP TABLE customers; --", None, "203.0.113.18"),
    ],
)
def test_list_search_is_plain_text_matching(
    tmp_path: Path,
    query: str,
    expected: str | None,
    absent: str,
) -> None:
    environment, client = prepared(tmp_path)

    response = client.get("/lists", params={"q": query})
    table_text = response.text.split("<section", 1)[1]

    assert response.status_code == 200

    if expected is not None:
        assert expected in table_text

    assert absent not in table_text

    with environment.data_session_factory() as session:
        assert session.get(Customer, "CUS-0001") is not None


def test_list_parameters_are_bounded_and_printable(tmp_path: Path) -> None:
    _, client = prepared(tmp_path)

    assert client.get("/lists", params={"q": "A" * 65}).status_code == 400
    assert client.get("/lists?q=%00").status_code == 400
    assert client.get("/lists?customer=%E2%80%AE").status_code == 400

    fallback = client.get("/lists", params={"customer": "CUS-9999"})

    assert fallback.status_code == 200
    assert "203.0.113.18" in fallback.text


def test_audit_page_shows_summary_filters_and_events(tmp_path: Path) -> None:
    _, client = prepared(tmp_path)

    text = client.get("/audit", params={"run": "RUN-ONE"}).text

    assert "Eventi · RUN-ONE" in text
    assert "7 eventi, pagina 1 di 1" in text
    assert "di 8" in text
    assert "9812" in text
    assert "MODEL_RESPONSE_REJECTED" in text

    problems = client.get(
        "/audit",
        params={"run": "RUN-ONE", "tipo": "errori"},
    ).text
    writes = client.get(
        "/audit",
        params={"run": "RUN-ONE", "tipo": "scritture"},
    ).text
    unknown_filter = client.get(
        "/audit",
        params={"run": "RUN-ONE", "tipo": "altro"},
    ).text

    assert "1 eventi, pagina 1 di 1" in problems
    assert "TOOL_RESULT" not in problems
    assert "1 eventi, pagina 1 di 1" in writes
    assert "create_decision_plan" in writes
    assert "7 eventi" in unknown_filter


def test_audit_events_are_paginated(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    write_run(
        environment,
        "long.jsonl",
        [
            audit_line("RUN-LONG", "TOOL_RESULT", step=index)
            for index in range(250)
        ],
    )
    client = logged_in_client(environment)

    first = client.get("/audit", params={"run": "RUN-LONG"}).text
    third = client.get("/audit", params={"run": "RUN-LONG", "page": 3}).text
    beyond = client.get(
        "/audit",
        params={"run": "RUN-LONG", "page": 99},
    ).text

    assert first.count("<li>") == 100
    assert "pagina 1 di 3" in first
    assert "page=2" in first
    assert third.count("<li>") == 50
    assert "#249" in third
    assert "pagina 3 di 3" in beyond
    assert client.get("/audit?run=RUN-LONG&page=0").status_code == 400
    assert client.get("/audit?run=RUN-LONG&page=abc").status_code == 400


TRAVERSAL_RUNS = [
    "../ioc",
    "..\\ioc",
    "../../auth.db",
    "run-one.jsonl/../../ioc.db",
    "/etc/passwd",
    "C:\\Windows\\win.ini",
    "run-one",
    "run-one.jsonl",
    "RUN-ONE/../RUN-ONE",
    "RUN-ONE\x00",
    "RUN-ONE\n",
    "nascosto/RUN-HIDDEN",
    "RUN-HIDDEN",
    "RUN-TXT",
    "",
    ".",
    "..",
    "A" * 101,
]


@pytest.mark.parametrize("run", TRAVERSAL_RUNS)
@pytest.mark.parametrize("path", ["/audit", "/audit/download"])
def test_audit_run_cannot_leave_the_configured_directory(
    tmp_path: Path,
    run: str,
    path: str,
) -> None:
    environment, client = prepared(tmp_path)
    hidden = environment.log_directory / "nascosto"
    hidden.mkdir()
    (hidden / "hidden.jsonl").write_text(
        audit_line("RUN-HIDDEN", "RUN_STARTED") + "\n",
        encoding="ascii",
    )
    (environment.log_directory / "note.txt").write_text(
        audit_line("RUN-TXT", "RUN_STARTED") + "\n",
        encoding="ascii",
    )

    response = client.get(path, params={"run": run})

    assert response.status_code in {400, 404}
    assert "SQLite format" not in response.text
    assert "RUN_STARTED" not in response.text
    assert "attachment" not in response.headers.get(
        "content-disposition",
        "",
    )


def test_audit_ignores_symbolic_links_and_oversized_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    environment, client = prepared(tmp_path)
    outside = tmp_path / "fuori.jsonl"
    outside.write_text(
        audit_line("RUN-OUTSIDE", "RUN_STARTED") + "\n",
        encoding="ascii",
    )

    try:
        os.symlink(outside, environment.log_directory / "link.jsonl")
    except OSError:
        pass

    monkeypatch.setattr(
        "secure_ioc_agent.web.audit_reader.MAX_LOG_FILE_BYTES",
        600,
    )
    write_run(
        environment,
        "big.jsonl",
        [audit_line("RUN-BIG", "TOOL_RESULT") for _ in range(10)],
    )

    text = client.get("/audit").text

    assert "RUN-OUTSIDE" not in text
    assert "RUN-BIG" not in text
    assert client.get("/audit?run=RUN-OUTSIDE").status_code == 404
    assert "File non letti" in text


def test_audit_download_returns_the_run_as_ndjson_attachment(
    tmp_path: Path,
) -> None:
    environment, client = prepared(tmp_path)

    response = client.get("/audit/download", params={"run": "RUN-ONE"})

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/x-ndjson"
    assert (
        response.headers["content-disposition"]
        == 'attachment; filename="RUN-ONE.jsonl"'
    )
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"
    assert (
        response.content
        == (environment.log_directory / "run-one.jsonl").read_bytes()
    )


@pytest.mark.parametrize(
    "timestamp",
    ["0001-01-01T00:00:00+23:59", "9999-12-31T23:59:59-23:59"],
)
def test_unrepresentable_timestamp_is_an_invalid_line_not_an_error(
    tmp_path: Path,
    timestamp: str,
) -> None:
    environment, client = prepared(tmp_path)
    edge = json.loads(audit_line("RUN-EDGE", "RUN_STARTED"))
    edge["timestamp"] = timestamp
    write_run(
        environment,
        "edge.jsonl",
        [
            json.dumps(edge),
            audit_line("RUN-EDGE", "TOOL_RESULT", step=1),
        ],
    )

    overview = client.get("/")
    audit = client.get("/audit", params={"run": "RUN-EDGE"})
    download = client.get("/audit/download", params={"run": "RUN-EDGE"})

    assert overview.status_code == 200
    assert audit.status_code == 200
    assert download.status_code == 200
    assert "Righe non valide ignorate: 1" in audit.text
    assert "1 eventi, pagina 1 di 1" in audit.text
    assert timestamp.encode() not in download.content


def test_run_spread_over_several_files_is_flagged_with_origins(
    tmp_path: Path,
) -> None:
    environment, client = prepared(tmp_path)
    write_run(
        environment,
        "run-vero.jsonl",
        [
            audit_line("RUN-VERO", "RUN_STARTED"),
            audit_line(
                "RUN-VERO",
                "STOP_CONDITION",
                step=1,
                details={"reason": "RUN_FAILED"},
            ),
        ],
    )
    write_run(
        environment,
        "zz-altro.jsonl",
        [
            audit_line(
                "RUN-VERO",
                "STOP_CONDITION",
                step=2,
                details={"reason": "COMPLETED"},
            ),
        ],
    )

    page = client.get("/audit", params={"run": "RUN-VERO"}).text
    overview = client.get("/").text

    assert "compare in 2 file diversi" in page
    assert "run-vero.jsonl, zz-altro.jsonl" in page
    assert page.count('<span class="small mono">zz-altro.jsonl</span>') == 1
    assert page.count('<span class="small mono">run-vero.jsonl</span>') == 2
    assert re.search(
        r'<span class="mono">RUN-VERO</span><span class="badge badge-warn">'
        r'ESITI DISCORDANTI</span><span class="small mono">[^<]*</span>'
        r'<span class="small">più file</span>',
        page,
    )
    assert "più file" in overview
    assert 'badge badge-warn">ESITI DISCORDANTI' in overview
    single = client.get("/audit", params={"run": "RUN-ONE"}).text
    assert "file diversi" not in single
    assert "run-one.jsonl" in single


def test_console_events_from_another_file_stay_out_of_the_timeline(
    tmp_path: Path,
) -> None:
    environment, client = prepared(tmp_path)
    write_run(
        environment,
        "console-operator.jsonl",
        [audit_line("CONSOLE-OPERATOR", "LOGIN_SUCCEEDED")],
    )
    write_run(
        environment,
        "falso.jsonl",
        [
            audit_line(
                "CONSOLE-OPERATOR",
                "PLAN_DECISION_RECORDED",
                details={"decision": "DECISIONE-INVENTATA"},
            ),
            audit_line(
                "CONSOLE-ANALYST",
                "LOGIN_SUCCEEDED",
                details={"user_id": "AN-INVENTATO"},
            ),
        ],
    )

    operator = client.get("/audit", params={"run": "CONSOLE-OPERATOR"})
    analyst = client.get("/audit", params={"run": "CONSOLE-ANALYST"})
    download = client.get(
        "/audit/download",
        params={"run": "CONSOLE-OPERATOR"},
    )

    assert operator.status_code == 200
    assert "DECISIONE-INVENTATA" not in operator.text
    assert "AN-INVENTATO" not in analyst.text
    assert b"DECISIONE-INVENTATA" not in download.content
    assert "Eventi delle console ignorati" in operator.text
    assert (
        "fuori dal file della rispettiva console: 2, nei file "
        '<span class="mono">falso.jsonl</span>'
    ) in operator.text


def test_pages_answer_while_files_wait_for_a_later_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    environment, client = prepared(tmp_path)
    for number in range(6):
        write_run(
            environment,
            f"many-{number}.jsonl",
            [audit_line(f"RUN-MANY-{number}", "TOOL_RESULT")] * 30,
        )
    monkeypatch.setattr(
        "secure_ioc_agent.web.audit_reader.MAX_BYTES_READ_PER_REFRESH",
        20_000,
    )
    client = logged_in_client(environment)

    first = client.get("/audit")

    assert first.status_code == 200
    assert "File non ancora letti" in first.text

    for _ in range(10):
        page = client.get("/audit")
        assert page.status_code == 200
        if "File non ancora letti" not in page.text:
            break

    assert "File non ancora letti" not in page.text
    assert "RUN-MANY-5" in page.text


def test_audit_download_requires_the_run_parameter(tmp_path: Path) -> None:
    _, client = prepared(tmp_path)

    assert client.get("/audit/download").status_code == 400


def test_console_audit_file_is_listed_as_a_run(tmp_path: Path) -> None:
    _, client = prepared(tmp_path)

    text = client.get("/audit", params={"run": "CONSOLE-ANALYST"}).text

    assert "LOGIN_SUCCEEDED" in text
    assert ANALYST_PASSWORD not in text


def test_data_engine_refuses_every_write(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    seed_data(environment)
    engine = create_readonly_sqlite_engine(str(environment.database_path))
    factory = create_session_factory(engine)

    with factory() as session:
        customer = session.get(Customer, "CUS-0001")
        assert customer is not None
        customer.name = "modificato"

        # Refused by the read-only authorizer when the statement is
        # prepared ("not authorized"), before mode=ro ("readonly"):
        # DatabaseError is the parent of OperationalError.
        with pytest.raises(DatabaseError, match="not authorized|readonly"):
            session.commit()

    with engine.connect() as connection, pytest.raises(DatabaseError):
        connection.exec_driver_sql("PRAGMA query_only=OFF")
        connection.exec_driver_sql("DELETE FROM customers")

    with environment.data_session_factory() as session:
        stored = session.get(Customer, "CUS-0001")
        assert stored is not None
        assert stored.name == XSS_NAME


@pytest.mark.parametrize(
    "path",
    ["missing.db", "data.txt", "", "   "],
)
def test_readonly_engine_never_creates_a_database(
    tmp_path: Path,
    path: str,
) -> None:
    target = str(tmp_path / path) if path.strip() else path

    with pytest.raises(ValueError):
        create_readonly_sqlite_engine(target)

    assert list(tmp_path.iterdir()) == []


def test_browsing_every_page_leaves_database_and_logs_unchanged(
    tmp_path: Path,
) -> None:
    environment, client = prepared(tmp_path)
    run_file = environment.log_directory / "run-one.jsonl"
    database_before = environment.database_path.read_bytes()
    log_before = run_file.read_bytes()

    for path in (
        *PAGES,
        "/lists?q=203&customer=CUS-0001",
        "/audit?run=RUN-ONE&tipo=errori&page=2",
        "/audit/download?run=RUN-ONE",
    ):
        assert client.get(path).status_code == 200

    assert environment.database_path.read_bytes() == database_before
    assert run_file.read_bytes() == log_before
    assert sorted(
        path.name for path in environment.log_directory.iterdir()
    ) == ["console-analyst.jsonl", "run-one.jsonl"]


def test_post_to_consultation_pages_is_not_allowed(tmp_path: Path) -> None:
    _, client = prepared(tmp_path)

    for path in (*PAGES, "/audit/download"):
        response = client.post(
            path,
            data={"x": "1"},
            headers={"Origin": ANALYST_ORIGIN},
        )

        assert response.status_code == 405


def test_web_package_never_reaches_the_model_or_the_mcp_servers() -> None:
    forbidden = re.compile(
        r"secure_ioc_agent\.providers"
        r"|secure_ioc_agent\.mcp_server\.(?!clock\b|input_limits\b)"
        r"|secure_ioc_agent\.harness\.(?!console_text\b"
        r"|plan_confirmation_context\b|intent_notices\b)"
        r"|\bimport mcp\b|\bfrom mcp\b"
        r"|urllib\.request|http\.client|\bsocket\b|subprocess"
    )

    for source in Path("src/secure_ioc_agent/web").glob("*.py"):
        text = source.read_text(encoding="utf-8")

        assert forbidden.search(text) is None, source.name


def test_audit_page_uses_links_instead_of_drop_down_lists(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    seed_data(environment)
    seed_audit(environment)
    write_run(
        environment,
        "run-two.jsonl",
        [
            audit_line("RUN-TWO", "RUN_STARTED", minute=30),
            audit_line("RUN-TWO", "RUN_FAILED", step=1, success=False, minute=31),
        ],
    )
    client = logged_in_client(environment)

    text = client.get("/audit", params={"run": "RUN-ONE", "tipo": "errori"}).text

    assert "<select" not in text
    assert ">Mostra</button>" not in text
    assert "Scarica JSONL" in text
    # Runs: most recent first, each keeps the chosen event type; the
    # selected one is marked.
    two = text.index('href="/audit?run=RUN-TWO&amp;tipo=errori"')
    one = text.index('href="/audit?run=RUN-ONE&amp;tipo=errori"')
    assert two < one
    assert re.search(
        r'<a class="run-link" href="/audit\?run=RUN-ONE&amp;tipo=errori" aria-current="page">',
        text,
    )
    assert "16/11/2026 17:30 UTC" in text
    # Event types: pills that keep the chosen run.
    assert re.search(
        r'<a class="tab" href="/audit\?run=RUN-ONE&amp;tipo=errori" aria-current="page">',
        text,
    )
    assert '<a class="tab" href="/audit?run=RUN-ONE&amp;tipo=tutti">Tutti</a>' in text
    assert '<a class="tab" href="/audit?run=RUN-ONE&amp;tipo=scritture">Solo scritture</a>' in text


def test_no_console_page_keeps_a_filter_only_drop_down(tmp_path: Path) -> None:
    _, client = prepared(tmp_path)

    for path in (*PAGES, "/audit?run=RUN-ONE"):
        text = client.get(path).text
        assert "<select" not in text, path
        assert ">Mostra</button>" not in text, path
