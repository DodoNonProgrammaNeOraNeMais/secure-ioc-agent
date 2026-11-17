"""Request filtering and security headers shared by both consoles."""

from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

MAX_FORM_BODY_BYTES = 16_384
BODY_TOO_LARGE_TEXT = "Corpo della richiesta troppo grande"
_SERVER_ERROR_TEXT = "Errore interno"
ALLOWED_METHODS = frozenset({"GET", "POST"})
FORM_CONTENT_TYPE = "application/x-www-form-urlencoded"

# No script is ever allowed: the pages are plain HTML forms and links.
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'none'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)

SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    # "same-origin" and not "no-referrer": with "no-referrer" browsers
    # send "Origin: null" on form submissions, and the Origin check
    # below could not tell the console from another site. Nothing is
    # sent to other origins in either case.
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


class ConsoleSecurityMiddleware:
    """Check Host, method, body size and Origin; add security headers.

    The Host check stops DNS rebinding (a hostile site whose name is
    made to resolve to 127.0.0.1); the Origin check stops forms sent by
    other sites with the cookies of the logged-in user.
    """

    def __init__(
        self,
        app: ASGIApp,
        allowed_hosts: frozenset[str],
    ) -> None:
        self._app = app
        self._allowed_hosts = allowed_hosts

    async def __call__(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        if scope["type"] == "lifespan":
            await self._app(scope, receive, send)
            return

        if scope["type"] != "http":
            # WebSocket and any other protocol are not part of the console.
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return

        headers = Headers(scope=scope)
        rejection = self._rejection(scope["method"], headers)

        if rejection is not None:
            status, text = rejection
            await _send_plain(send, status, text)
            return

        response_started = False

        async def send_with_headers(message: Message) -> None:
            nonlocal response_started

            if message["type"] == "http.response.start":
                response_started = True
                _apply_security_headers(MutableHeaders(scope=message))

            await send(message)

        if scope["method"] == "POST":
            # _rejection accepted exactly one decimal Content-Length.
            receive = _counting_receive(
                receive,
                limit=min(
                    MAX_FORM_BODY_BYTES,
                    int(headers["content-length"]),
                ),
            )

        try:
            await self._app(scope, receive, send_with_headers)
        except BodyTooLargeError:
            if not response_started:
                await _send_plain(send, 413, BODY_TOO_LARGE_TEXT)
        except Exception:
            # Errors raised outside the routes would otherwise leave as
            # Starlette's 500 without the security headers. The text is
            # fixed: no exception name or file path reaches the client.
            # The exception is raised again so that the server logs it;
            # Starlette sends nothing more once a response has started.
            if not response_started:
                await _send_plain(send, 500, _SERVER_ERROR_TEXT)
            raise

    def _rejection(
        self,
        method: str,
        headers: Headers,
    ) -> tuple[int, str] | None:
        """Return status and text when the request must be refused."""
        hosts = headers.getlist("host")

        if len(hosts) != 1 or hosts[0] not in self._allowed_hosts:
            return 400, "Host non ammesso"

        if method not in ALLOWED_METHODS:
            return 405, "Metodo non ammesso"

        if method != "POST":
            return None

        if "transfer-encoding" in headers:
            # Browser forms always declare Content-Length. A chunked body,
            # alone or next to Content-Length, would be read past the
            # declared size by the HTTP server.
            return 411, "Lunghezza del corpo richiesta"

        content_lengths = headers.getlist("content-length")

        if len(content_lengths) != 1 or not content_lengths[0].isdecimal():
            return 411, "Lunghezza del corpo richiesta"

        if int(content_lengths[0]) > MAX_FORM_BODY_BYTES:
            return 413, BODY_TOO_LARGE_TEXT

        content_type = headers.get("content-type", "")

        if content_type.split(";")[0].strip().lower() != FORM_CONTENT_TYPE:
            return 415, "Tipo di contenuto non ammesso"

        if not _same_origin(headers, expected=f"http://{hosts[0]}"):
            return 403, "Origine della richiesta non ammessa"

        return None


class BodyTooLargeError(HTTPException):
    """The body received is longer than allowed or than declared.

    It derives from HTTPException so that FastAPI raises it again while
    reading a form, instead of turning it into a generic 400.
    """

    def __init__(self) -> None:
        super().__init__(status_code=413, detail=BODY_TOO_LARGE_TEXT)


def _counting_receive(receive: Receive, limit: int) -> Receive:
    """Wrap receive and stop once the body bytes exceed the limit.

    The Content-Length check alone trusts a header: this counts the
    bytes actually received before any of them reaches the application.
    """
    received = 0

    async def counted() -> Message:
        nonlocal received
        message = await receive()

        if message["type"] == "http.request":
            received += len(message.get("body", b""))

            if received > limit:
                raise BodyTooLargeError

        return message

    return counted


def _same_origin(
    headers: Headers,
    expected: str,
) -> bool:
    """Return whether Origin, or Referer without Origin, is the console."""
    origins = headers.getlist("origin")

    if origins:
        return len(origins) == 1 and origins[0] == expected

    referers = headers.getlist("referer")

    if len(referers) != 1:
        return False

    return referers[0] == expected or referers[0].startswith(
        expected + "/"
    )


def _apply_security_headers(headers: MutableHeaders) -> None:
    """Set the security headers, replacing any value already present."""
    for name, value in SECURITY_HEADERS.items():
        headers[name] = value


async def _send_plain(
    send: Send,
    status: int,
    text: str,
) -> None:
    """Send a short plain-text refusal with the security headers."""
    body = text.encode("utf-8")
    headers = MutableHeaders(
        headers={
            "content-type": "text/plain; charset=utf-8",
            "content-length": str(len(body)),
        }
    )
    _apply_security_headers(headers)

    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": headers.raw,
        }
    )
    await send({"type": "http.response.body", "body": body})
