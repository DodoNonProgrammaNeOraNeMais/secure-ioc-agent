"""Read-only analyst console.

No route here calls the model or an MCP server, and none changes data:
the IOC database is opened with mode=ro and the audit files are only
read. The only forms are login and logout.
"""

from pathlib import Path as FilePath
from typing import Annotated

from fastapi import Depends, FastAPI, Path, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import Response
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.audit.console_audit import ConsoleAuditLog
from secure_ioc_agent.backend.operator_accounts import ConsoleKind
from secure_ioc_agent.mcp_server.clock import Clock, read_clock, system_clock
from secure_ioc_agent.mcp_server.input_limits import MAX_LOOKUP_LENGTH
from secure_ioc_agent.web.analyst_views import (
    load_overview_counters,
    load_request_detail,
    load_request_rows,
    load_security_lists,
)
from secure_ioc_agent.web.audit_reader import (
    EVENT_FILTERS,
    EVENTS_PAGE_SIZE,
    FILTER_ALL,
    RUN_ID_PATTERN,
    filter_records,
    read_audit_directory,
    summarize_run,
)
from secure_ioc_agent.web.auth import SessionContext
from secure_ioc_agent.web.core import (
    HOME_PATH,
    ConsoleCore,
    NavigationItem,
)
from secure_ioc_agent.web.settings import (
    DEFAULT_PORTS,
    LOOPBACK_HOST,
    ConsoleSettings,
    ConsoleSettingsError,
)

REQUESTS_PATH = "/requests"
LISTS_PATH = "/lists"
AUDIT_PATH = "/audit"
AUDIT_DOWNLOAD_PATH = "/audit/download"
RECENT_RUNS = 10
MAX_PAGE_NUMBER = 100_000


def create_analyst_app(
    settings: ConsoleSettings,
    auth_session_factory: sessionmaker[Session],
    data_session_factory: sessionmaker[Session],
    log_directory: FilePath,
    audit_log: ConsoleAuditLog,
    clock: Clock = system_clock,
    operator_port: int = DEFAULT_PORTS[ConsoleKind.OPERATOR],
) -> FastAPI:
    """Create the analyst console: consultation only.

    data_session_factory must come from a read-only engine (see
    create_readonly_sqlite_engine); log_directory is fixed at startup.
    """
    if settings.kind is not ConsoleKind.ANALYST:
        raise ConsoleSettingsError(
            "Analyst console requires analyst settings"
        )

    audit_directory = log_directory.resolve()

    if not audit_directory.is_dir():
        raise ConsoleSettingsError("Log directory does not exist")

    core = ConsoleCore(
        settings=settings,
        auth_session_factory=auth_session_factory,
        audit_log=audit_log,
        navigation=(
            NavigationItem("Panoramica", HOME_PATH),
            NavigationItem("Richieste", REQUESTS_PATH),
            NavigationItem("Liste", LISTS_PATH),
            NavigationItem("Audit", AUDIT_PATH),
            NavigationItem(
                "Console operatore",
                f"http://{LOOPBACK_HOST}:{operator_port}/",
                outlined=True,
            ),
        ),
        clock=clock,
    )
    session_dependency = Depends(core.require_session)

    def require_printable(value: str | None) -> str | None:
        """Refuse query text with control or bidirectional characters."""
        if value is not None and not value.isprintable():
            raise RequestValidationError([])

        return value

    @core.app.get(HOME_PATH)
    def overview(
        request: Request,
        context: Annotated[SessionContext, session_dependency],
    ) -> Response:
        with data_session_factory() as session:
            counters = load_overview_counters(
                session,
                now=read_clock(clock),
            )
            requests = load_request_rows(session)

        runs = read_audit_directory(audit_directory).summaries()

        return core.render(
            request,
            "overview.html",
            {
                "counters": counters,
                "requests": requests,
                "runs": runs[:RECENT_RUNS],
            },
            session_context=context,
        )

    @core.app.get(REQUESTS_PATH)
    def request_list(
        request: Request,
        context: Annotated[SessionContext, session_dependency],
    ) -> Response:
        with data_session_factory() as session:
            requests = load_request_rows(session)

        return core.render(
            request,
            "requests.html",
            {"requests": requests},
            session_context=context,
        )

    @core.app.get(REQUESTS_PATH + "/{request_id}")
    def request_detail(
        request: Request,
        context: Annotated[SessionContext, session_dependency],
        request_id: Annotated[
            str,
            Path(min_length=1, max_length=MAX_LOOKUP_LENGTH),
        ],
    ) -> Response:
        require_printable(request_id)

        with data_session_factory() as session:
            detail = load_request_detail(session, request_id)

        if detail is None:
            return core.not_found(request, context)

        return core.render(
            request,
            "request_detail.html",
            {"detail": detail},
            session_context=context,
        )

    @core.app.get(LISTS_PATH)
    def security_lists(
        request: Request,
        context: Annotated[SessionContext, session_dependency],
        customer: Annotated[
            str | None,
            Query(max_length=MAX_LOOKUP_LENGTH),
        ] = None,
        q: Annotated[
            str | None,
            Query(max_length=MAX_LOOKUP_LENGTH),
        ] = None,
    ) -> Response:
        search = (require_printable(q) or "").strip()

        with data_session_factory() as session:
            lists = load_security_lists(
                session,
                customer_id=require_printable(customer),
                search=search or None,
                now=read_clock(clock),
            )

        return core.render(
            request,
            "lists.html",
            {"lists": lists, "search": search},
            session_context=context,
        )

    @core.app.get(AUDIT_PATH)
    def audit_events(
        request: Request,
        context: Annotated[SessionContext, session_dependency],
        run: Annotated[str | None, Query(max_length=100)] = None,
        tipo: Annotated[str, Query(max_length=20)] = FILTER_ALL,
        page: Annotated[int, Query(ge=1, le=MAX_PAGE_NUMBER)] = 1,
    ) -> Response:
        index = read_audit_directory(audit_directory)
        summaries = index.summaries()
        event_filter = tipo if tipo in EVENT_FILTERS else FILTER_ALL

        if run is None:
            selected = summaries[0].run_id if summaries else None
        elif RUN_ID_PATTERN.fullmatch(run) is None or run not in index.runs:
            return core.not_found(request, context)
        else:
            selected = run

        records = (
            filter_records(index.runs[selected], event_filter)
            if selected is not None
            else ()
        )
        page_count = max(1, -(-len(records) // EVENTS_PAGE_SIZE))
        current_page = min(page, page_count)
        start = (current_page - 1) * EVENTS_PAGE_SIZE

        return core.render(
            request,
            "audit.html",
            {
                "summaries": summaries,
                "selected": selected,
                "summary": (
                    summarize_run(selected, index.runs[selected])
                    if selected is not None
                    else None
                ),
                "filters": EVENT_FILTERS,
                "event_filter": event_filter,
                "records": records[start : start + EVENTS_PAGE_SIZE],
                "record_count": len(records),
                "page": current_page,
                "page_count": page_count,
                "invalid_lines": index.invalid_lines,
                "skipped_files": index.skipped_files,
            },
            session_context=context,
        )

    @core.app.get(AUDIT_DOWNLOAD_PATH)
    def audit_download(
        request: Request,
        context: Annotated[SessionContext, session_dependency],
        run: Annotated[str, Query(max_length=100)],
    ) -> Response:
        index = read_audit_directory(audit_directory)

        if RUN_ID_PATTERN.fullmatch(run) is None or run not in index.runs:
            return core.not_found(request, context)

        # The run ID matched RUN_ID_PATTERN: only letters, digits, dot,
        # underscore and hyphen can reach the header below.
        return Response(
            content=b"".join(
                record.raw_line + b"\n" for record in index.runs[run]
            ),
            media_type="application/x-ndjson",
            headers={
                "Content-Disposition": (
                    f'attachment; filename="{run}.jsonl"'
                ),
            },
        )

    return core.app
