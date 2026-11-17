"""Body limits counted on the bytes received, and errors with headers.

The requests are sent straight to the ASGI application, so that the
declared Content-Length, the Transfer-Encoding header and the body
chunks can differ as they would from a hostile local client.
"""

from pathlib import Path
from urllib.parse import urlencode

import anyio
import pytest
from console_helpers import (
    ANALYST_COOKIE,
    ANALYST_ID,
    ANALYST_ORIGIN,
    ANALYST_PASSWORD,
    ConsoleEnvironment,
    create_console_environment,
    csrf_from,
    make_client,
)
from fastapi import FastAPI
from starlette.testclient import TestClient
from starlette.types import Message

from secure_ioc_agent.backend.operator_accounts import ConsoleKind
from secure_ioc_agent.web.security import (
    MAX_FORM_BODY_BYTES,
    SECURITY_HEADERS,
)

HOST = ANALYST_ORIGIN.removeprefix("http://")


def prepared_login(
    environment: ConsoleEnvironment,
) -> tuple[FastAPI, bytes, bytes]:
    """Return the app, a valid login body and the cookies of the page."""
    app = environment.analyst_app()
    client = make_client(app, ANALYST_ORIGIN)
    page = client.get("/login")
    body = urlencode(
        {
            "user_id": ANALYST_ID,
            "password": ANALYST_PASSWORD,
            "csrf_token": csrf_from(page),
        }
    ).encode("ascii")
    cookies = "; ".join(
        f"{name}={value}" for name, value in client.cookies.items()
    ).encode("ascii")
    return app, body, cookies


def send_raw(
    app: FastAPI,
    headers: list[tuple[bytes, bytes]],
    chunks: list[bytes],
) -> tuple[int, dict[str, str], bytes]:
    """Send one POST /login and return status, headers and body."""
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/login",
        "raw_path": b"/login",
        "query_string": b"",
        "root_path": "",
        "headers": headers,
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 8801),
    }
    pending = [
        {
            "type": "http.request",
            "body": chunk,
            "more_body": index < len(chunks) - 1,
        }
        for index, chunk in enumerate(chunks)
    ]
    sent: list[Message] = []

    async def receive() -> Message:
        if pending:
            return pending.pop(0)
        return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        sent.append(message)

    async def run() -> None:
        await app(scope, receive, send)

    anyio.run(run)

    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(
        m.get("body", b"") for m in sent if m["type"] == "http.response.body"
    )
    response_headers = {
        key.decode("latin-1"): value.decode("latin-1")
        for key, value in start["headers"]
    }
    return start["status"], response_headers, body


def form_headers(
    cookies: bytes,
    extra: list[tuple[bytes, bytes]],
) -> list[tuple[bytes, bytes]]:
    return [
        (b"host", HOST.encode("ascii")),
        (b"origin", ANALYST_ORIGIN.encode("ascii")),
        (b"content-type", b"application/x-www-form-urlencoded"),
        (b"cookie", cookies),
        *extra,
    ]


def login_events(environment: ConsoleEnvironment) -> list[object]:
    return [
        event["event"]
        for event in environment.audit_events(ConsoleKind.ANALYST)
        if event["event"] == "LOGIN_SUCCEEDED"
    ]


def padded(body: bytes, total: int) -> bytes:
    """Prefix filler fields so that the login fields come last."""
    filler = b"x=" + b"A" * (total - len(body) - 3) + b"&"
    return filler + body


def test_honest_login_still_works_at_asgi_level(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    app, body, cookies = prepared_login(environment)

    status, _, _ = send_raw(
        app,
        form_headers(
            cookies,
            [(b"content-length", str(len(body)).encode("ascii"))],
        ),
        [body],
    )

    assert status == 303
    assert login_events(environment) == ["LOGIN_SUCCEEDED"]


@pytest.mark.parametrize(
    "total",
    [MAX_FORM_BODY_BYTES + 1, 20_135, 256 * 1024],
)
def test_body_longer_than_declared_and_than_the_limit_is_refused(
    tmp_path: Path,
    total: int,
) -> None:
    environment = create_console_environment(tmp_path)
    app, body, cookies = prepared_login(environment)
    content = padded(body, total)

    status, headers, response = send_raw(
        app,
        form_headers(cookies, [(b"content-length", b"100")]),
        [content[i : i + 4096] for i in range(0, len(content), 4096)],
    )

    assert status == 413
    assert headers["x-content-type-options"] == "nosniff"
    assert ANALYST_PASSWORD.encode("ascii") not in response
    assert login_events(environment) == []


def test_body_longer_than_declared_is_refused_under_the_limit(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    app, body, cookies = prepared_login(environment)
    content = padded(body, 2_000)

    status, _, _ = send_raw(
        app,
        form_headers(cookies, [(b"content-length", b"50")]),
        [content],
    )

    assert status == 413
    assert login_events(environment) == []


@pytest.mark.parametrize(
    "extra",
    [
        [(b"transfer-encoding", b"chunked")],
        [(b"content-length", b"10"), (b"transfer-encoding", b"chunked")],
        [(b"transfer-encoding", b"chunked"), (b"content-length", b"10")],
        [(b"transfer-encoding", b"identity"), (b"content-length", b"200")],
    ],
)
def test_post_with_transfer_encoding_is_refused(
    tmp_path: Path,
    extra: list[tuple[bytes, bytes]],
) -> None:
    environment = create_console_environment(tmp_path)
    app, body, cookies = prepared_login(environment)

    status, headers, _ = send_raw(
        app,
        form_headers(cookies, extra),
        [padded(body, 256 * 1024)],
    )

    assert status == 411
    assert headers["cache-control"] == "no-store"
    assert login_events(environment) == []


def test_unexpected_error_answers_500_with_every_security_header(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    app = environment.analyst_app()

    def broken() -> None:
        raise RuntimeError(f"guasto in {tmp_path}")

    app.add_api_route("/guasto", broken)
    client = TestClient(
        app,
        base_url=ANALYST_ORIGIN,
        follow_redirects=False,
        raise_server_exceptions=False,
    )

    response = client.get("/guasto")

    assert response.status_code == 500
    for name, value in SECURITY_HEADERS.items():
        assert response.headers[name] == value
    assert response.text == "Errore interno"
    assert "RuntimeError" not in response.text
    assert str(tmp_path) not in response.text
    assert ANALYST_COOKIE not in response.headers.get("set-cookie", "")
