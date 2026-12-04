from pathlib import Path

import httpx2
import pytest
from console_helpers import (
    ANALYST_COOKIE,
    ANALYST_ID,
    ANALYST_ORIGIN,
    ANALYST_PASSWORD,
    OPERATOR_COOKIE,
    OPERATOR_ID,
    OPERATOR_ORIGIN,
    OPERATOR_PASSWORD,
    create_console_environment,
    csrf_from,
    log_in,
    make_client,
    post_form,
)
from fastapi import FastAPI
from fastapi.routing import APIRoute
from sqlalchemy import select
from starlette.testclient import TestClient

from secure_ioc_agent.audit.jsonl_logger import AuditLoggingError
from secure_ioc_agent.backend.account_service import disable_account
from secure_ioc_agent.backend.database import create_sqlite_engine
from secure_ioc_agent.backend.operator_accounts import (
    AccountRole,
    ConsoleKind,
    ConsoleSession,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.backend.session_service import hash_session_token
from secure_ioc_agent.cli.run_console import build_console_app, parse_arguments
from secure_ioc_agent.web.core import LOGIN_ERROR_MESSAGE
from secure_ioc_agent.web.settings import (
    ConsoleSettings,
    ConsoleSettingsError,
)

EXPECTED_CSP = (
    "default-src 'self'; script-src 'none'; object-src 'none'; "
    "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)


def analyst_client(tmp_path: Path) -> tuple[TestClient, FastAPI]:
    environment = create_console_environment(tmp_path)
    app = environment.analyst_app()
    return make_client(app, ANALYST_ORIGIN), app


def set_cookie_header(response: httpx2.Response, name: str) -> str:
    headers = response.headers.get_list("set-cookie")

    for header in headers:
        if header.startswith(f"{name}="):
            return str(header)

    raise AssertionError(f"Cookie {name} was not set")


@pytest.mark.parametrize("host", ["0.0.0.0", "localhost", "::1", "192.168.1.10", ""])
def test_settings_refuse_any_host_other_than_loopback(host: str) -> None:
    with pytest.raises(ConsoleSettingsError):
        ConsoleSettings(kind=ConsoleKind.ANALYST, port=8801, host=host)


@pytest.mark.parametrize("port", [0, 80, 1023, 65536, -1])
def test_settings_refuse_ports_outside_the_user_range(port: int) -> None:
    with pytest.raises(ConsoleSettingsError):
        ConsoleSettings(kind=ConsoleKind.ANALYST, port=port)


def test_startup_refuses_other_hosts_before_creating_anything(
    tmp_path: Path,
) -> None:
    (tmp_path / "logs").mkdir()

    with pytest.raises(ConsoleSettingsError):
        build_console_app(
            kind=ConsoleKind.OPERATOR,
            database=str(tmp_path / "ioc.db"),
            auth_database=str(tmp_path / "auth.db"),
            log_directory=str(tmp_path / "logs"),
            port=8802,
            host="0.0.0.0",
        )

    assert not (tmp_path / "auth.db").exists()


def test_startup_builds_each_console_on_loopback(tmp_path: Path) -> None:
    (tmp_path / "logs").mkdir()
    database_path = tmp_path / "ioc.db"
    engine = create_sqlite_engine(
        f"sqlite+pysqlite:///{database_path.as_posix()}"
    )
    create_database_schema(engine)
    engine.dispose()

    for kind, port in (
        (ConsoleKind.ANALYST, 8801),
        (ConsoleKind.OPERATOR, 8802),
    ):
        app, settings = build_console_app(
            kind=kind,
            database=str(database_path),
            auth_database=str(tmp_path / "auth.db"),
            log_directory=str(tmp_path / "logs"),
            port=port,
        )

        assert settings.host == "127.0.0.1"
        assert isinstance(app, FastAPI)


def test_security_headers_on_every_kind_of_response(tmp_path: Path) -> None:
    client, _ = analyst_client(tmp_path)

    responses = [
        client.get("/login"),
        client.get("/"),
        client.get("/static/console.css"),
        client.get("/non-esiste"),
        client.get("/login", headers={"Host": "evil.example"}),
        client.post("/login", data={"user_id": "x"}),
    ]

    assert [response.status_code for response in responses] == [
        200,
        303,
        200,
        404,
        400,
        403,
    ]

    for response in responses:
        assert response.headers["content-security-policy"] == EXPECTED_CSP
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["referrer-policy"] == "same-origin"
        assert response.headers["cache-control"] == "no-store"


def test_pages_contain_no_script_inline_style_or_external_resource(
    tmp_path: Path,
) -> None:
    client, _ = analyst_client(tmp_path)
    log_in(client, ANALYST_ORIGIN, ANALYST_ID, ANALYST_PASSWORD)

    for path in ("/login", "/"):
        text = client.get(path, follow_redirects=True).text.lower()

        assert "<script" not in text
        assert "style=" not in text
        assert "https://" not in text
        assert "//fonts" not in text

    stylesheet = client.get("/static/console.css").text

    assert "http" not in stylesheet
    assert "@import" not in stylesheet


@pytest.mark.parametrize(
    "host",
    [
        "evil.example",
        "evil.example:8801",
        "127.0.0.1",
        "127.0.0.1:9999",
        "localhost",
        "127.0.0.1:8801.evil.example",
    ],
)
def test_foreign_host_header_is_rejected(tmp_path: Path, host: str) -> None:
    client, _ = analyst_client(tmp_path)

    response = client.get("/login", headers={"Host": host})

    assert response.status_code == 400


def test_localhost_with_the_console_port_is_accepted(tmp_path: Path) -> None:
    client, _ = analyst_client(tmp_path)

    response = client.get("/login", headers={"Host": "localhost:8801"})

    assert response.status_code == 200


def test_no_documentation_or_schema_endpoints(tmp_path: Path) -> None:
    client, _ = analyst_client(tmp_path)

    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


@pytest.mark.parametrize("method", ["PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
def test_only_get_and_post_are_served(tmp_path: Path, method: str) -> None:
    client, _ = analyst_client(tmp_path)

    response = client.request(
        method,
        "/login",
        headers={"Origin": ANALYST_ORIGIN},
    )

    assert response.status_code == 405


def test_login_sets_a_hardened_session_cookie(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)

    response = log_in(client, ANALYST_ORIGIN, ANALYST_ID, ANALYST_PASSWORD)

    assert response.status_code == 303
    assert response.headers["location"] == "/"

    cookie = set_cookie_header(response, ANALYST_COOKIE)
    attributes = {part.strip().lower() for part in cookie.split(";")[1:]}

    assert "httponly" in attributes
    assert "samesite=strict" in attributes
    assert "path=/" in attributes
    assert not any(part.startswith("max-age") for part in attributes)
    assert not any(part.startswith("domain") for part in attributes)

    raw_token = cookie.split(";")[0].split("=", 1)[1]

    with environment.auth_session_factory() as session:
        stored = session.scalars(select(ConsoleSession)).one()

    assert stored.token_hash == hash_session_token(raw_token)
    assert raw_token.encode() not in (tmp_path / "auth.db").read_bytes()

    home = client.get("/")

    assert home.status_code == 200
    assert ANALYST_ID in home.text
    assert "analista" in home.text


def test_the_two_consoles_use_different_cookie_names(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    analyst = make_client(environment.analyst_app(), ANALYST_ORIGIN)
    operator = make_client(environment.operator_app(), OPERATOR_ORIGIN)

    analyst_login = log_in(
        analyst, ANALYST_ORIGIN, OPERATOR_ID, OPERATOR_PASSWORD
    )
    operator_login = log_in(
        operator, OPERATOR_ORIGIN, OPERATOR_ID, OPERATOR_PASSWORD
    )

    assert ANALYST_COOKIE != OPERATOR_COOKIE
    set_cookie_header(analyst_login, ANALYST_COOKIE)
    set_cookie_header(operator_login, OPERATOR_COOKIE)


def test_login_failures_are_indistinguishable(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)

    environment.add_account(
        "AN-DISATTIVO",
        role=AccountRole.ANALYST,
        password="password-disattivo-01",
    )
    environment.add_account(
        "AN-BLOCCATO",
        role=AccountRole.ANALYST,
        password="password-bloccato-01",
    )

    with environment.auth_session_factory() as session:
        disable_account(session, "AN-DISATTIVO", now=environment.clock())
        session.commit()

    app = environment.analyst_app()

    locking_client = make_client(app, ANALYST_ORIGIN)
    for _ in range(5):
        log_in(locking_client, ANALYST_ORIGIN, "AN-BLOCCATO", "sbagliata-000001")

    attempts = [
        ("AN-NESSUNO", "password-qualunque-01"),
        (ANALYST_ID, "password-sbagliata-01"),
        ("AN-DISATTIVO", "password-disattivo-01"),
        ("AN-BLOCCATO", "password-bloccato-01"),
        ("non valido!", "password-qualunque-01"),
        ("", ""),
    ]
    bodies: set[str] = set()

    for user_id, password in attempts:
        client = make_client(app, ANALYST_ORIGIN)
        page = client.get("/login")
        token = csrf_from(page)
        response = post_form(
            client,
            "/login",
            {"user_id": user_id, "password": password, "csrf_token": token},
            ANALYST_ORIGIN,
        )

        assert response.status_code == 401
        assert ANALYST_COOKIE not in response.headers.get("set-cookie", "")
        assert "Credenziali non valide" in response.text
        bodies.add(response.text.replace(token, "TOKEN"))

    assert len(bodies) == 1
    assert LOGIN_ERROR_MESSAGE.replace("'", "&#39;") in next(iter(bodies))


def test_lock_after_five_failures_then_login_again_after_fifteen_minutes(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)

    for _ in range(5):
        response = log_in(
            client, ANALYST_ORIGIN, ANALYST_ID, "password-sbagliata-01"
        )
        assert response.status_code == 401

    assert (
        log_in(client, ANALYST_ORIGIN, ANALYST_ID, ANALYST_PASSWORD).status_code
        == 401
    )

    events = environment.audit_events(ConsoleKind.ANALYST)
    names = [event["event"] for event in events]

    assert names.count("LOGIN_FAILED") == 6
    assert names.count("ACCOUNT_LOCKED") == 1
    assert events[-1]["details"] == {
        "console": "ANALYST",
        "reason": "LOCKED",
        "during_session": False,
        "user_id": ANALYST_ID,
    }

    environment.clock.advance(minutes=15)

    assert (
        log_in(client, ANALYST_ORIGIN, ANALYST_ID, ANALYST_PASSWORD).status_code
        == 303
    )


def test_wrong_role_cannot_enter_the_operator_console(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    operator = make_client(environment.operator_app(), OPERATOR_ORIGIN)

    denied = log_in(operator, OPERATOR_ORIGIN, ANALYST_ID, ANALYST_PASSWORD)

    assert denied.status_code == 401
    assert "Credenziali non valide" in denied.text
    assert operator.get("/").status_code == 303

    allowed = log_in(operator, OPERATOR_ORIGIN, OPERATOR_ID, OPERATOR_PASSWORD)

    assert allowed.status_code == 303
    assert operator.get("/").status_code == 200

    events = environment.audit_events(ConsoleKind.OPERATOR)

    assert events[0]["event"] == "LOGIN_FAILED"
    assert events[0]["details"] == {
        "console": "OPERATOR",
        "reason": "ROLE_NOT_ALLOWED",
        "during_session": False,
        "user_id": ANALYST_ID,
    }


def test_operator_role_can_enter_the_analyst_console(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)

    response = log_in(client, ANALYST_ORIGIN, OPERATOR_ID, OPERATOR_PASSWORD)

    assert response.status_code == 303
    assert "operatore" in client.get("/").text


def test_analyst_session_cookie_is_useless_on_the_operator_console(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    analyst = make_client(environment.analyst_app(), ANALYST_ORIGIN)
    login = log_in(analyst, ANALYST_ORIGIN, OPERATOR_ID, OPERATOR_PASSWORD)
    raw_token = set_cookie_header(login, ANALYST_COOKIE).split(";")[0].split(
        "=", 1
    )[1]

    operator = make_client(environment.operator_app(), OPERATOR_ORIGIN)
    operator.cookies.set(OPERATOR_COOKIE, raw_token)

    assert operator.get("/").status_code == 303
    assert analyst.get("/").status_code == 200


def test_pages_require_a_session(tmp_path: Path) -> None:
    client, _ = analyst_client(tmp_path)

    response = client.get("/")

    assert response.status_code == 303
    assert response.headers["location"] == "/login"


def test_idle_session_expires_and_is_audited(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)
    log_in(client, ANALYST_ORIGIN, ANALYST_ID, ANALYST_PASSWORD)

    environment.clock.advance(minutes=14)
    assert client.get("/").status_code == 200

    environment.clock.advance(minutes=15)
    expired = client.get("/")

    assert expired.status_code == 303
    assert expired.headers["location"] == "/login"

    client.get("/")
    events = [
        event
        for event in environment.audit_events(ConsoleKind.ANALYST)
        if event["event"] == "SESSION_EXPIRED"
    ]

    assert len(events) == 1
    details = events[0]["details"]
    assert isinstance(details, dict)
    assert details["user_id"] == ANALYST_ID
    assert details["reason"] == "IDLE_TIMEOUT"


def test_session_expires_after_eight_hours_of_continuous_use(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)
    log_in(client, ANALYST_ORIGIN, ANALYST_ID, ANALYST_PASSWORD)

    for _ in range(47):
        environment.clock.advance(minutes=10)
        assert client.get("/").status_code == 200

    environment.clock.advance(minutes=10)

    assert client.get("/").status_code == 303

    reasons = [
        event["details"]
        for event in environment.audit_events(ConsoleKind.ANALYST)
        if event["event"] == "SESSION_EXPIRED"
    ]
    assert len(reasons) == 1
    assert isinstance(reasons[0], dict)
    assert reasons[0]["reason"] == "ABSOLUTE_TIMEOUT"


def test_each_login_issues_a_new_token_and_ends_the_previous_session(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    app = environment.analyst_app()
    client = make_client(app, ANALYST_ORIGIN)

    first = log_in(client, ANALYST_ORIGIN, ANALYST_ID, ANALYST_PASSWORD)
    first_token = set_cookie_header(first, ANALYST_COOKIE).split(";")[0]

    # A second login from the same browser, with the old cookie attached.
    prelogin = make_client(app, ANALYST_ORIGIN)
    page = prelogin.get("/login")
    client.cookies.set(
        f"{ANALYST_COOKIE}_prelogin",
        prelogin.cookies[f"{ANALYST_COOKIE}_prelogin"],
    )
    second = post_form(
        client,
        "/login",
        {
            "user_id": ANALYST_ID,
            "password": ANALYST_PASSWORD,
            "csrf_token": csrf_from(page),
        },
        ANALYST_ORIGIN,
    )
    second_token = set_cookie_header(second, ANALYST_COOKIE).split(";")[0]

    assert second.status_code == 303
    assert first_token != second_token

    stale = make_client(app, ANALYST_ORIGIN)
    stale.cookies.set(ANALYST_COOKIE, first_token.split("=", 1)[1])

    assert stale.get("/").status_code == 303
    assert client.get("/").status_code == 200


def test_logout_invalidates_the_session_on_the_server(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    app = environment.analyst_app()
    client = make_client(app, ANALYST_ORIGIN)
    login = log_in(client, ANALYST_ORIGIN, ANALYST_ID, ANALYST_PASSWORD)
    raw_token = set_cookie_header(login, ANALYST_COOKIE).split(";")[0].split(
        "=", 1
    )[1]

    response = post_form(
        client,
        "/logout",
        {"csrf_token": csrf_from(client.get("/"))},
        ANALYST_ORIGIN,
    )

    assert response.status_code == 303
    assert response.headers["location"] == "/login"

    replay = make_client(app, ANALYST_ORIGIN)
    replay.cookies.set(ANALYST_COOKIE, raw_token)

    assert replay.get("/").status_code == 303
    assert [
        event["event"]
        for event in environment.audit_events(ConsoleKind.ANALYST)
    ] == ["LOGIN_SUCCEEDED", "LOGOUT"]


def test_logout_is_not_available_via_get(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)
    log_in(client, ANALYST_ORIGIN, ANALYST_ID, ANALYST_PASSWORD)

    assert client.get("/logout").status_code == 405
    assert client.get("/").status_code == 200


@pytest.mark.parametrize("token", [None, "", "0" * 64, "x" * 200])
def test_logout_without_valid_csrf_token_is_rejected(
    tmp_path: Path,
    token: str | None,
) -> None:
    environment = create_console_environment(tmp_path)
    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)
    log_in(client, ANALYST_ORIGIN, ANALYST_ID, ANALYST_PASSWORD)

    response = post_form(
        client,
        "/logout",
        {"altro": "x"} if token is None else {"csrf_token": token},
        ANALYST_ORIGIN,
    )

    assert response.status_code == (400 if token == "x" * 200 else 403)
    assert client.get("/").status_code == 200


def test_invalid_form_answer_does_not_echo_submitted_values(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)
    page = client.get("/login")

    response = post_form(
        client,
        "/login",
        {
            "user_id": ANALYST_ID,
            "password": "segreto-troppo-lungo-" + "x" * 1100,
            "csrf_token": csrf_from(page),
        },
        ANALYST_ORIGIN,
    )

    assert response.status_code == 400
    assert "segreto-troppo-lungo" not in response.text
    assert response.headers["content-type"].startswith("text/html")


def test_csrf_token_of_another_session_is_rejected(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    app = environment.analyst_app()
    first = make_client(app, ANALYST_ORIGIN)
    second = make_client(app, ANALYST_ORIGIN)
    log_in(first, ANALYST_ORIGIN, ANALYST_ID, ANALYST_PASSWORD)
    log_in(second, ANALYST_ORIGIN, OPERATOR_ID, OPERATOR_PASSWORD)

    response = post_form(
        first,
        "/logout",
        {"csrf_token": csrf_from(second.get("/"))},
        ANALYST_ORIGIN,
    )

    assert response.status_code == 403
    assert first.get("/").status_code == 200


@pytest.mark.parametrize("token", [None, "", "0" * 64])
def test_login_without_valid_csrf_token_is_rejected(
    tmp_path: Path,
    token: str | None,
) -> None:
    environment = create_console_environment(tmp_path)
    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)
    client.get("/login")
    data = {"user_id": ANALYST_ID, "password": ANALYST_PASSWORD}

    if token is not None:
        data["csrf_token"] = token

    response = post_form(client, "/login", data, ANALYST_ORIGIN)

    assert response.status_code == 403
    assert environment.audit_events(ConsoleKind.ANALYST) == []


def test_login_csrf_token_is_bound_to_the_prelogin_cookie(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    app = environment.analyst_app()
    victim = make_client(app, ANALYST_ORIGIN)
    attacker = make_client(app, ANALYST_ORIGIN)
    victim.get("/login")

    response = post_form(
        victim,
        "/login",
        {
            "user_id": ANALYST_ID,
            "password": ANALYST_PASSWORD,
            "csrf_token": csrf_from(attacker.get("/login")),
        },
        ANALYST_ORIGIN,
    )

    assert response.status_code == 403


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": "http://evil.example"},
        {"Origin": "null"},
        {"Origin": "https://127.0.0.1:8801"},
        {"Origin": "http://127.0.0.1:8802"},
        {"Origin": "http://127.0.0.1:8801.evil.example"},
        {"Origin": "http://localhost:8801"},
        {},
        {"Referer": "http://evil.example/"},
        {"Referer": "http://127.0.0.1:8801.evil.example/login"},
        {
            "Origin": "http://evil.example",
            "Referer": "http://127.0.0.1:8801/login",
        },
    ],
)
def test_foreign_or_missing_origin_is_rejected(
    tmp_path: Path,
    headers: dict[str, str],
) -> None:
    environment = create_console_environment(tmp_path)
    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)
    page = client.get("/login")

    response = client.post(
        "/login",
        data={
            "user_id": ANALYST_ID,
            "password": ANALYST_PASSWORD,
            "csrf_token": csrf_from(page),
        },
        headers=headers,
    )

    assert response.status_code == 403
    assert environment.audit_events(ConsoleKind.ANALYST) == []


def test_referer_is_used_when_origin_is_absent(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)
    page = client.get("/login")

    response = client.post(
        "/login",
        data={
            "user_id": ANALYST_ID,
            "password": ANALYST_PASSWORD,
            "csrf_token": csrf_from(page),
        },
        headers={"Referer": "http://127.0.0.1:8801/login"},
    )

    assert response.status_code == 303


def test_oversized_and_non_form_bodies_are_rejected(tmp_path: Path) -> None:
    client, _ = analyst_client(tmp_path)

    oversized = client.post(
        "/login",
        data={"user_id": "A" * 20_000},
        headers={"Origin": ANALYST_ORIGIN},
    )
    as_json = client.post(
        "/login",
        json={"user_id": ANALYST_ID},
        headers={"Origin": ANALYST_ORIGIN},
    )

    assert oversized.status_code == 413
    assert as_json.status_code == 415


def test_audit_never_contains_passwords_or_unknown_identifiers(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)

    log_in(client, ANALYST_ORIGIN, "IGNOTO-XYZ", "password-in-chiaro-01")
    log_in(client, ANALYST_ORIGIN, ANALYST_ID, "password-in-chiaro-02")
    login = log_in(client, ANALYST_ORIGIN, ANALYST_ID, ANALYST_PASSWORD)
    raw_token = set_cookie_header(login, ANALYST_COOKIE).split(";")[0].split(
        "=", 1
    )[1]

    text = environment.audit_text(ConsoleKind.ANALYST)
    events = environment.audit_events(ConsoleKind.ANALYST)

    assert "password-in-chiaro" not in text
    assert ANALYST_PASSWORD not in text
    assert "IGNOTO-XYZ" not in text
    assert raw_token not in text
    assert [event["event"] for event in events] == [
        "LOGIN_FAILED",
        "LOGIN_FAILED",
        "LOGIN_SUCCEEDED",
    ]
    assert events[0]["details"] == {
        "console": "ANALYST",
        "reason": "UNKNOWN_USER",
        "during_session": False,
    }
    assert all(event["run_id"] == "CONSOLE-ANALYST" for event in events)


def test_login_fails_closed_when_audit_cannot_be_written(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    environment = create_console_environment(tmp_path)
    app = environment.analyst_app()
    client = TestClient(
        app,
        base_url=ANALYST_ORIGIN,
        follow_redirects=False,
        raise_server_exceptions=False,
    )
    page = client.get("/login")

    def failing_write(self: object, event: object) -> None:
        raise AuditLoggingError("Audit event could not be written")

    monkeypatch.setattr(
        "secure_ioc_agent.audit.jsonl_logger.JsonlAuditLogger.write",
        failing_write,
    )

    response = post_form(
        client,
        "/login",
        {
            "user_id": ANALYST_ID,
            "password": ANALYST_PASSWORD,
            "csrf_token": csrf_from(page),
        },
        ANALYST_ORIGIN,
    )

    assert response.status_code == 503
    assert ANALYST_COOKIE not in response.headers.get("set-cookie", "")

    with environment.auth_session_factory() as session:
        assert session.scalars(select(ConsoleSession)).all() == []


def test_stored_text_is_escaped_and_control_characters_neutralized(
    tmp_path: Path,
) -> None:
    from secure_ioc_agent.web.core import create_template_environment

    template = create_template_environment().from_string(
        "<p>{{ value }}</p>"
    )

    rendered = template.render(
        value="<script>alert(1)</script>\u202eevil\x1b[2J\x00"
    )

    assert rendered == (
        "<p>&lt;script&gt;alert(1)&lt;/script&gt;"
        "\\u202eevil\\u001b[2J\\u0000</p>"
    )


def test_templates_never_mark_values_as_safe() -> None:
    templates = Path("src/secure_ioc_agent/web/templates")

    for template in templates.glob("*.html"):
        text = template.read_text(encoding="utf-8")

        assert "|safe" not in text.replace(" ", "")
        assert "autoescape" not in text
        assert "<script" not in text.lower()


def test_analyst_console_has_no_state_changing_route_besides_auth(
    tmp_path: Path,
) -> None:
    _, app = analyst_client(tmp_path)
    unsafe_routes: set[tuple[str, str]] = set()

    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue

        for method in route.methods or set():
            if method not in {"GET", "HEAD"}:
                unsafe_routes.add((method, route.path))

    assert unsafe_routes == {("POST", "/login"), ("POST", "/logout")}


def test_agent_command_style_is_an_operator_option(tmp_path: Path) -> None:
    (tmp_path / "logs").mkdir()
    database_path = tmp_path / "ioc.db"
    engine = create_sqlite_engine(f"sqlite+pysqlite:///{database_path.as_posix()}")
    create_database_schema(engine)
    engine.dispose()
    def build(kind: ConsoleKind, port: int, agent_command: str) -> FastAPI:
        app, _ = build_console_app(
            kind=kind,
            database=str(database_path),
            auth_database=str(tmp_path / "auth.db"),
            log_directory=str(tmp_path / "logs"),
            port=port,
            agent_command=agent_command,
        )
        return app

    assert isinstance(build(ConsoleKind.OPERATOR, 8802, "docker"), FastAPI)

    with pytest.raises(ConsoleSettingsError, match="console operatore"):
        build(ConsoleKind.ANALYST, 8801, "docker")

    with pytest.raises(ConsoleSettingsError, match="powershell o docker"):
        build(ConsoleKind.OPERATOR, 8802, "bash")


def test_agent_command_option_is_parsed() -> None:
    arguments = parse_arguments(
        ["operator", "--database", "x.db", "--auth-database", "a.db", "--log-dir", "logs",
         "--agent-command", "docker"]
    )
    assert arguments.agent_command == "docker"
    default = parse_arguments(
        ["operator", "--database", "x.db", "--auth-database", "a.db", "--log-dir", "logs"]
    )
    assert default.agent_command is None
