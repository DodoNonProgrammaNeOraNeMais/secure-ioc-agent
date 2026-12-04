"""Shared part of the two consoles: security, login, logout, templates."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Form, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from markupsafe import Markup
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.audit.console_audit import ConsoleAuditLog
from secure_ioc_agent.audit.jsonl_logger import AuditLoggingError
from secure_ioc_agent.backend.operator_accounts import (
    AccountRole,
    ConsoleKind,
)
from secure_ioc_agent.backend.session_service import SESSION_IDLE_TIMEOUT
from secure_ioc_agent.harness.console_text import (
    normalize_line_endings,
    printable_for_console,
)
from secure_ioc_agent.mcp_server.clock import Clock, system_clock
from secure_ioc_agent.web.auth import (
    MAX_TOKEN_LENGTH,
    ConsoleAuth,
    LoginCsrf,
    SessionContext,
    tokens_match,
)
from secure_ioc_agent.web.security import (
    BODY_TOO_LARGE_TEXT,
    BodyTooLargeError,
    ConsoleSecurityMiddleware,
)
from secure_ioc_agent.web.settings import ConsoleSettings

_WEB_DIRECTORY = Path(__file__).resolve().parent
LOGIN_PATH = "/login"
LOGOUT_PATH = "/logout"
HOME_PATH = "/"
# Default of optional form fields: a missing field is handled as empty
# text and refused by the checks, never by an automatic error answer.
_EMPTY = ""

LOGIN_ERROR_MESSAGE = (
    "Credenziali non valide. Dopo 5 tentativi l'account resta "
    "bloccato 15 minuti."
)
CONSOLE_TITLES: dict[ConsoleKind, str] = {
    ConsoleKind.ANALYST: "Console analista",
    ConsoleKind.OPERATOR: "Console operatore",
    ConsoleKind.SIMULATOR: "Simulatore",
}
DEMO_BAND_TEXT = (
    "Strumento dimostrativo, fuori dal sistema: nessuna email reale viene "
    "inviata, l'agente non usa questa console."
)
ROLE_LABELS: dict[AccountRole, str] = {
    AccountRole.ANALYST: "analista",
    AccountRole.OPERATOR: "operatore",
}


class LoginRequiredError(Exception):
    """Raised when a page is requested without a valid session."""


class RequestRejectedError(Exception):
    """Raised when a form fails the anti-CSRF check."""


@dataclass(frozen=True, slots=True)
class NavigationItem:
    """One link of the console navigation bar."""

    label: str
    path: str
    outlined: bool = False


def _neutralize_text(value: object) -> object:
    """Escape control and bidirectional characters of every printed text.

    Applied by Jinja2 to each expression before HTML escaping, so no
    template can forget it. Markup values are produced only by Jinja2
    itself (macros, template blocks), never from stored data.

    Line endings are read as LF first: in HTML a carriage return is only
    a line break, and printing it as the visible text "\\u000d" inside a
    textarea would make it part of the value submitted again.
    """
    if isinstance(value, str) and not isinstance(value, Markup):
        return printable_for_console(normalize_line_endings(value))

    return value


_OK_STATES = frozenset(
    {
        "COMPLETED",
        "RUN_COMPLETED",
        "APPLIED",
        "APPROVED",
        "GRANTED",
        "USED",
        "PROCESSED",
        "ACTIVE",
        "CLOSED",
        "EXCEPTION",
        "ADD_TO_EXCEPTION_LIST",
        "attiva",
        "autorizzato",
        "citato",
    }
)
_BAD_STATES = frozenset(
    {
        "FAILED",
        "RUN_FAILED",
        "DENIED",
        "BLOCK",
        "ADD_TO_BLOCKLIST",
        "AUDIT_ERROR",
        "PROVIDER_ERROR",
        "non autorizzato",
        "non citato",
    }
)


def _badge_class(state: object) -> str:
    """Return the CSS class of a status label; unknown states are amber."""
    if state in _OK_STATES:
        return "badge badge-ok"

    if state in _BAD_STATES:
        return "badge badge-bad"

    return "badge badge-warn"


def _format_datetime(value: object) -> str:
    """Format a timestamp as day/month/year hour:minute in UTC."""
    if not isinstance(value, datetime):
        return "nessuna"

    return value.astimezone(UTC).strftime("%d/%m/%Y %H:%M UTC")


def create_template_environment(
    extra_template_directories: Sequence[Path] = (),
) -> Environment:
    """Create the Jinja2 environment used by every console page.

    Extra directories (the simulator's pages) are searched first; the
    shared base, login and error pages always come from the web package.
    """
    environment = Environment(
        loader=FileSystemLoader(
            [*extra_template_directories, _WEB_DIRECTORY / "templates"]
        ),
        autoescape=True,
        undefined=StrictUndefined,
        finalize=_neutralize_text,
    )
    environment.filters["badge"] = _badge_class
    environment.filters["dt"] = _format_datetime

    return environment


class ConsoleCore:
    """FastAPI application with the parts common to both consoles."""

    def __init__(
        self,
        settings: ConsoleSettings,
        auth_session_factory: sessionmaker[Session],
        audit_log: ConsoleAuditLog,
        navigation: Sequence[NavigationItem] = (),
        clock: Clock = system_clock,
        extra_template_directories: Sequence[Path] = (),
    ) -> None:
        self.settings = settings
        self.clock = clock
        self.auth = ConsoleAuth(
            kind=settings.kind,
            session_factory=auth_session_factory,
            audit_log=audit_log,
            clock=clock,
        )
        self.audit_log = audit_log
        self._navigation = tuple(navigation)
        self._login_csrf = LoginCsrf(settings.kind)
        self._templates = Jinja2Templates(
            env=create_template_environment(extra_template_directories)
        )
        # No interactive API documentation and no OpenAPI schema.
        self.app = FastAPI(
            title=CONSOLE_TITLES[settings.kind],
            docs_url=None,
            redoc_url=None,
            openapi_url=None,
        )
        self.app.add_middleware(
            ConsoleSecurityMiddleware,
            allowed_hosts=settings.allowed_hosts,
        )
        self.app.mount(
            "/static",
            StaticFiles(directory=_WEB_DIRECTORY / "static"),
            name="static",
        )
        self._register_handlers()
        self._register_auth_routes()

    def require_session(
        self,
        request: Request,
    ) -> SessionContext:
        """Dependency: return the logged-in user or redirect to login."""
        context = self.auth.resolve(
            request.cookies.get(self.settings.session_cookie_name)
        )

        if context is None:
            raise LoginRequiredError

        return context

    def csrf_dependency(
        self,
    ) -> Callable[..., SessionContext]:
        """Return the dependency that every state-changing form uses."""

        def require_csrf(
            request: Request,
            csrf_token: Annotated[
                str,
                Form(max_length=MAX_TOKEN_LENGTH),
            ] = _EMPTY,
        ) -> SessionContext:
            context = self.require_session(request)

            if not tokens_match(context.csrf_token, csrf_token):
                raise RequestRejectedError

            return context

        return require_csrf

    def render(
        self,
        request: Request,
        template_name: str,
        context: Mapping[str, object] | None = None,
        session_context: SessionContext | None = None,
        status_code: int = 200,
    ) -> Response:
        """Render one page with the values common to every template."""
        values: dict[str, object] = {
            "console_title": CONSOLE_TITLES[self.settings.kind],
            "console_kind": self.settings.kind.value,
            "navigation": self._navigation,
            "current_section": self._current_section(request.url.path),
            "user_id": None,
            "display_name": None,
            "role_label": None,
            "csrf_value": None,
            "demo_band": (
                DEMO_BAND_TEXT
                if self.settings.kind is ConsoleKind.SIMULATOR
                else None
            ),
        }

        if session_context is not None:
            values["user_id"] = session_context.user_id
            values["display_name"] = session_context.display_name
            values["role_label"] = ROLE_LABELS[session_context.role]
            values["csrf_value"] = session_context.csrf_token

        if context is not None:
            values.update(context)

        return self._templates.TemplateResponse(
            request,
            template_name,
            values,
            status_code=status_code,
        )

    def not_found(
        self,
        request: Request,
        session_context: SessionContext,
    ) -> Response:
        """Render the page shown when a record does not exist."""
        return self.render(
            request,
            "error.html",
            {
                "heading": "Elemento non trovato",
                "message": "L'elemento richiesto non esiste.",
            },
            session_context=session_context,
            status_code=404,
        )

    def _current_section(self, path: str) -> str | None:
        """Return the navigation path that contains the requested page."""
        for item in self._navigation:
            if path == item.path or (
                item.path != HOME_PATH
                and path.startswith(item.path + "/")
            ):
                return item.path

        return None

    def _register_handlers(self) -> None:
        """Register the handlers of authentication and audit failures."""
        cookie_name = self.settings.session_cookie_name

        def login_required(
            request: Request,
            exc: Exception,
        ) -> Response:
            del request, exc
            response = RedirectResponse(LOGIN_PATH, status_code=303)
            response.delete_cookie(cookie_name, path="/")
            return response

        def request_rejected(
            request: Request,
            exc: Exception,
        ) -> Response:
            del exc
            return self.render(
                request,
                "error.html",
                {
                    "heading": "Richiesta non valida",
                    "message": (
                        "Il modulo non è più valido o non proviene da "
                        "questa console. Ricaricare la pagina e riprovare."
                    ),
                },
                status_code=403,
            )

        def audit_unavailable(
            request: Request,
            exc: Exception,
        ) -> Response:
            del exc
            return self.render(
                request,
                "error.html",
                {
                    "heading": "Registro di audit non scrivibile",
                    "message": (
                        "L'operazione non è stata eseguita perché non è "
                        "stato possibile registrarla nell'audit."
                    ),
                },
                status_code=503,
            )

        def invalid_form(
            request: Request,
            exc: Exception,
        ) -> Response:
            # The default answer would echo the submitted values, which
            # may include a password: only a fixed message is returned.
            del exc
            return self.render(
                request,
                "error.html",
                {
                    "heading": "Dati non validi",
                    "message": (
                        "I dati inviati non rispettano il formato previsto."
                    ),
                },
                status_code=400,
            )

        def body_too_large(
            request: Request,
            exc: Exception,
        ) -> Response:
            del exc
            return self.render(
                request,
                "error.html",
                {
                    "heading": "Richiesta troppo grande",
                    "message": BODY_TOO_LARGE_TEXT + ".",
                },
                status_code=413,
            )

        self.app.add_exception_handler(BodyTooLargeError, body_too_large)
        self.app.add_exception_handler(LoginRequiredError, login_required)
        self.app.add_exception_handler(
            RequestValidationError,
            invalid_form,
        )
        self.app.add_exception_handler(
            RequestRejectedError,
            request_rejected,
        )
        self.app.add_exception_handler(
            AuditLoggingError,
            audit_unavailable,
        )

    def _register_auth_routes(self) -> None:
        """Register the login and logout routes."""
        settings = self.settings
        require_csrf = self.csrf_dependency()

        def login_page(
            request: Request,
            status_code: int = 200,
            error: str | None = None,
        ) -> Response:
            cookie_value = request.cookies.get(
                settings.prelogin_cookie_name
            )
            is_new = not LoginCsrf.is_well_formed(cookie_value)

            if is_new or cookie_value is None:
                cookie_value = LoginCsrf.new_cookie_value()

            response = self.render(
                request,
                "login.html",
                {
                    "csrf_value": self._login_csrf.token_for(
                        cookie_value
                    ),
                    "error": error,
                    "idle_minutes": int(
                        SESSION_IDLE_TIMEOUT.total_seconds() // 60
                    ),
                },
                status_code=status_code,
            )

            if is_new:
                response.set_cookie(
                    settings.prelogin_cookie_name,
                    cookie_value,
                    httponly=True,
                    samesite="strict",
                    path="/",
                )

            return response

        @self.app.get(LOGIN_PATH)
        def show_login(request: Request) -> Response:
            context = self.auth.resolve(
                request.cookies.get(settings.session_cookie_name)
            )

            if context is not None:
                return RedirectResponse(HOME_PATH, status_code=303)

            return login_page(request)

        @self.app.post(LOGIN_PATH)
        def submit_login(
            request: Request,
            user_id: Annotated[str, Form(max_length=64)] = _EMPTY,
            password: Annotated[str, Form(max_length=1024)] = _EMPTY,
            csrf_token: Annotated[
                str,
                Form(max_length=MAX_TOKEN_LENGTH),
            ] = _EMPTY,
        ) -> Response:
            cookie_value = request.cookies.get(
                settings.prelogin_cookie_name
            )

            if (
                cookie_value is None
                or not LoginCsrf.is_well_formed(cookie_value)
                or not tokens_match(
                    self._login_csrf.token_for(cookie_value),
                    csrf_token,
                )
            ):
                raise RequestRejectedError

            raw_token = self.auth.login(
                user_id=user_id,
                password=password,
                previous_token=request.cookies.get(
                    settings.session_cookie_name
                ),
            )

            if raw_token is None:
                return login_page(
                    request,
                    status_code=401,
                    error=LOGIN_ERROR_MESSAGE,
                )

            response = RedirectResponse(HOME_PATH, status_code=303)
            response.set_cookie(
                settings.session_cookie_name,
                raw_token,
                httponly=True,
                samesite="strict",
                path="/",
            )
            response.delete_cookie(
                settings.prelogin_cookie_name,
                path="/",
            )
            return response

        @self.app.post(LOGOUT_PATH)
        def submit_logout(
            request: Request,
            context: Annotated[SessionContext, Depends(require_csrf)],
        ) -> Response:
            del context
            self.auth.logout(
                request.cookies.get(settings.session_cookie_name)
            )
            response = RedirectResponse(LOGIN_PATH, status_code=303)
            response.delete_cookie(
                settings.session_cookie_name,
                path="/",
            )
            return response
