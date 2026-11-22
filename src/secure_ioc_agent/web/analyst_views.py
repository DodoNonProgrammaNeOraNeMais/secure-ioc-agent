"""Read-only queries behind the pages of the analyst console.

Every function only reads: the session passed in belongs to an engine
opened with mode=ro, so a write would be refused by SQLite anyway.
"""

import json
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from secure_ioc_agent.backend.customer_intent import assess_customer_intent
from secure_ioc_agent.backend.customer_statement import (
    CustomerStatement,
    statement_from_operation,
)
from secure_ioc_agent.backend.decision_plans import (
    DecisionPlan,
    DecisionPlanStatus,
)
from secure_ioc_agent.backend.message_eligibility import indicators_cited_in
from secure_ioc_agent.backend.models import (
    Customer,
    IndicatorRecord,
    MessageProcessingStatus,
    ReceivedMessage,
    ValidationRequest,
)
from secure_ioc_agent.backend.request_emails import (
    StoredRequestEmail,
    load_request_email,
)
from secure_ioc_agent.backend.request_lifecycle import OPEN_REQUEST_STATUSES
from secure_ioc_agent.backend.security_lists import (
    BlocklistEntry,
    ExceptionEntry,
)
from secure_ioc_agent.backend.sender_validation import (
    MessageSenderValidationError,
    validate_stored_message_sender,
)
from secure_ioc_agent.harness.intent_notices import (
    IntentNotice,
    intent_notice,
)
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType
from secure_ioc_agent.ingestion.indicator_extractor import (
    IndicatorExtractionError,
)
from secure_ioc_agent.ingestion.indicator_validator import (
    IndicatorValidationError,
)

MAX_ROWS = 500

INDICATOR_TYPE_LABELS: dict[str, str] = {
    IndicatorType.IPV4.value: "IPv4",
    IndicatorType.SHA256.value: "SHA-256",
}


@dataclass(frozen=True, slots=True)
class OverviewCounters:
    """Numbers shown at the top of the overview."""

    awaiting_requests: int
    received_messages: int
    awaiting_plans: int
    active_blocklist: int
    active_exceptions: int


@dataclass(frozen=True, slots=True)
class RequestRow:
    """One validation request in a list."""

    request_id: str
    customer_id: str
    customer_name: str
    status: str
    indicator_count: int
    indicator_types: str
    version: int
    created_at: datetime
    message_count: int


@dataclass(frozen=True, slots=True)
class IndicatorRow:
    """One indicator of a request, with what happened to it."""

    value: str
    type_label: str
    proposed_action: str
    cited: bool
    plan_references: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class MessageView:
    """One customer answer, shown as stored text."""

    message_id: str
    sender: str
    subject: str
    body_text: str
    received_at: datetime
    processing_status: str
    sender_authorized: bool


@dataclass(frozen=True, slots=True)
class PlanOperationNote:
    """Motivation and customer request shown for one plan operation.

    Every exception has a note; a block has one only when it comes with
    a warning. ``statement`` is None for a block and for an exception of
    a plan created in the previous format, whose exceptions carried a
    reason written by the model. ``notice`` is None when the plan's
    message is no longer available.
    """

    action: str
    value: str
    type_label: str
    is_exception: bool
    statement: CustomerStatement | None
    notice: IntentNotice | None


@dataclass(frozen=True, slots=True)
class PlanRow:
    """One decision plan of a request."""

    plan_id: str
    status: str
    operation_count: int
    payload_hash: str
    created_at: datetime
    operation_notes: tuple[PlanOperationNote, ...]


@dataclass(frozen=True, slots=True)
class CorrespondenceEntry:
    """One email of the correspondence of a request.

    ``direction`` is "sent" for the email sent to the customer (``email``
    set) and "received" for a reply of the customer (``message`` set).
    """

    direction: str
    at: datetime
    email: StoredRequestEmail | None = None
    message: MessageView | None = None


@dataclass(frozen=True, slots=True)
class RequestDetail:
    """Everything shown on the page of one request."""

    row: RequestRow
    indicators: tuple[IndicatorRow, ...]
    messages: tuple[MessageView, ...]
    plans: tuple[PlanRow, ...]
    correspondence: tuple[CorrespondenceEntry, ...] = ()


@dataclass(frozen=True, slots=True)
class CustomerOption:
    """One customer in the selection list."""

    customer_id: str
    name: str


@dataclass(frozen=True, slots=True)
class BlocklistRow:
    """One blocklist entry."""

    value: str
    type_label: str
    source_request_id: str
    created_at: datetime
    active: bool


@dataclass(frozen=True, slots=True)
class ExceptionRow:
    """One exception entry with its current state.

    ``statement_message_id`` is set only when an applied plan of the
    source request quotes, for this indicator, exactly the stored text:
    the text is then the customer's own words from that message.
    Otherwise the entry predates quoted statements and ``reason`` is the
    motivation written at the time, shown as such.
    """

    value: str
    type_label: str
    reason: str
    statement_message_id: str | None
    valid_from: datetime
    valid_until: datetime | None
    state: str


@dataclass(frozen=True, slots=True)
class SecurityListsView:
    """Lists of the selected customer."""

    customers: tuple[CustomerOption, ...]
    selected_customer_id: str | None
    blocklist: tuple[BlocklistRow, ...]
    active_blocklist_count: int
    active_exceptions: tuple[ExceptionRow, ...]
    exception_history: tuple[ExceptionRow, ...]


def load_overview_counters(
    session: Session,
    now: datetime,
) -> OverviewCounters:
    """Count the items that are waiting for something."""

    def count(statement: Select[tuple[int]]) -> int:
        return int(session.scalar(statement) or 0)

    current_time = now.astimezone(UTC).replace(tzinfo=None)

    return OverviewCounters(
        awaiting_requests=count(
            select(func.count())
            .select_from(ValidationRequest)
            .where(ValidationRequest.status.in_(OPEN_REQUEST_STATUSES))
        ),
        received_messages=count(
            select(func.count())
            .select_from(ReceivedMessage)
            .where(
                ReceivedMessage.processing_status
                == MessageProcessingStatus.RECEIVED
            )
        ),
        awaiting_plans=count(
            select(func.count())
            .select_from(DecisionPlan)
            .where(
                DecisionPlan.status
                == DecisionPlanStatus.AWAITING_APPROVAL
            )
        ),
        active_blocklist=count(
            select(func.count())
            .select_from(BlocklistEntry)
            .where(BlocklistEntry.active.is_(True))
        ),
        active_exceptions=count(
            select(func.count())
            .select_from(ExceptionEntry)
            .where(
                ExceptionEntry.active.is_(True),
                (ExceptionEntry.valid_until.is_(None))
                | (ExceptionEntry.valid_until > current_time),
            )
        ),
    )


def load_request_rows(session: Session) -> list[RequestRow]:
    """Return the most recent validation requests."""
    requests = session.scalars(
        select(ValidationRequest)
        .order_by(
            ValidationRequest.created_at.desc(),
            ValidationRequest.id,
        )
        .limit(MAX_ROWS)
    )

    return [_to_request_row(request) for request in requests]


def load_request_detail(
    session: Session,
    request_id: str,
) -> RequestDetail | None:
    """Return one request with indicators, answers and plans."""
    request = session.get(ValidationRequest, request_id)

    if request is None:
        return None

    messages = sorted(
        request.received_messages,
        key=lambda message: (as_utc(message.received_at), message.id),
    )
    plans = list(
        session.scalars(
            select(DecisionPlan)
            .where(DecisionPlan.request_id == request.id)
            .order_by(DecisionPlan.created_at, DecisionPlan.id)
            .limit(MAX_ROWS)
        )
    )

    bodies = {message.id: message.body_text for message in messages}
    cited: set[Indicator] = set()

    for message in messages:
        try:
            cited |= indicators_cited_in(message.body_text)
        except IndicatorExtractionError:
            continue

    planned: dict[tuple[str, str], list[str]] = {}

    for plan in plans:
        for operation in plan_operations(plan.payload_json):
            key = (
                str(operation.get("indicator_type")),
                str(operation.get("normalized_value")),
            )
            planned.setdefault(key, []).append(
                f"{plan.id} · {operation.get('action')}"
            )

    indicator_rows = []

    for link in request.indicator_links:
        indicator = link.indicator.to_indicator()
        type_value = indicator.indicator_type.value
        value = str(indicator.value)
        indicator_rows.append(
            IndicatorRow(
                value=value,
                type_label=INDICATOR_TYPE_LABELS.get(type_value, type_value),
                proposed_action=link.proposed_action.value,
                cited=indicator in cited,
                plan_references=tuple(
                    planned.get((type_value, value), ())
                ),
            )
        )

    message_views = tuple(
        MessageView(
            message_id=message.id,
            sender=message.sender,
            subject=message.subject,
            body_text=message.body_text,
            received_at=as_utc(message.received_at),
            processing_status=message.processing_status.value,
            sender_authorized=sender_authorized(session, message.id),
        )
        for message in messages
    )
    sent_email = load_request_email(session, request.id)
    entries = [
        CorrespondenceEntry(
            direction="received",
            at=view.received_at,
            message=view,
        )
        for view in message_views
    ]

    if sent_email is not None:
        entries.append(
            CorrespondenceEntry(
                direction="sent",
                at=sent_email.sent_at,
                email=sent_email,
            )
        )

    # Date order; at the same instant the email sent comes first.
    entries.sort(key=lambda entry: (entry.at, entry.direction != "sent"))

    return RequestDetail(
        row=_to_request_row(request),
        indicators=tuple(indicator_rows),
        messages=message_views,
        correspondence=tuple(entries),
        plans=tuple(
            PlanRow(
                plan_id=plan.id,
                status=plan.status.value,
                operation_count=plan.operation_count,
                payload_hash=plan.payload_hash,
                created_at=as_utc(plan.created_at),
                operation_notes=_plan_notes(
                    plan.payload_json,
                    bodies.get(plan.message_id),
                ),
            )
            for plan in plans
        ),
    )


def load_security_lists(
    session: Session,
    customer_id: str | None,
    search: str | None,
    now: datetime,
) -> SecurityListsView:
    """Return blocklist and exceptions of one customer."""
    customers = tuple(
        CustomerOption(customer_id=customer.id, name=customer.name)
        for customer in session.scalars(
            select(Customer).order_by(Customer.id).limit(MAX_ROWS)
        )
    )
    known_ids = {customer.customer_id for customer in customers}
    selected = (
        customer_id
        if customer_id in known_ids
        else (customers[0].customer_id if customers else None)
    )

    if selected is None:
        return SecurityListsView(
            customers=customers,
            selected_customer_id=None,
            blocklist=(),
            active_blocklist_count=0,
            active_exceptions=(),
            exception_history=(),
        )

    blocklist_statement = (
        select(BlocklistEntry)
        .join(IndicatorRecord, BlocklistEntry.indicator)
        .where(BlocklistEntry.customer_id == selected)
        .order_by(BlocklistEntry.created_at.desc(), BlocklistEntry.id)
        .limit(MAX_ROWS)
    )
    exception_statement = (
        select(ExceptionEntry)
        .join(IndicatorRecord, ExceptionEntry.indicator)
        .where(ExceptionEntry.customer_id == selected)
        .order_by(ExceptionEntry.valid_from.desc(), ExceptionEntry.id)
        .limit(MAX_ROWS)
    )

    if search:
        # The search text is a bound parameter and its wildcard
        # characters are escaped: it is only ever compared as text.
        condition = IndicatorRecord.normalized_value.contains(
            search.lower(),
            autoescape=True,
        )
        blocklist_statement = blocklist_statement.where(condition)
        exception_statement = exception_statement.where(condition)

    blocklist = tuple(
        BlocklistRow(
            value=entry.indicator.normalized_value,
            type_label=_type_label(entry.indicator),
            source_request_id=entry.source_request_id,
            created_at=as_utc(entry.created_at),
            active=entry.active,
        )
        for entry in session.scalars(blocklist_statement)
    )

    active_exceptions: list[ExceptionRow] = []
    history: list[ExceptionRow] = []
    current_time = now.astimezone(UTC)
    sources_by_request: dict[str, dict[tuple[str, str, str], str]] = {}

    for exception in session.scalars(exception_statement):
        sources = sources_by_request.get(exception.source_request_id)

        if sources is None:
            sources = _statement_sources(session, exception.source_request_id)
            sources_by_request[exception.source_request_id] = sources

        valid_until = (
            as_utc(exception.valid_until)
            if exception.valid_until is not None
            else None
        )
        expired = valid_until is not None and valid_until <= current_time
        is_active = exception.active and not expired
        row = ExceptionRow(
            value=exception.indicator.normalized_value,
            type_label=_type_label(exception.indicator),
            reason=exception.reason,
            statement_message_id=sources.get(
                (
                    exception.indicator.indicator_type.value,
                    exception.indicator.normalized_value,
                    exception.reason,
                )
            ),
            valid_from=as_utc(exception.valid_from),
            valid_until=valid_until,
            state=(
                "attiva"
                if is_active
                else ("scaduta" if expired else "chiusa")
            ),
        )
        (active_exceptions if is_active else history).append(row)

    return SecurityListsView(
        customers=customers,
        selected_customer_id=selected,
        blocklist=blocklist,
        active_blocklist_count=sum(1 for row in blocklist if row.active),
        active_exceptions=tuple(active_exceptions),
        exception_history=tuple(history),
    )


def _statement_sources(
    session: Session,
    request_id: str,
) -> dict[tuple[str, str, str], str]:
    """Return the quotations of the applied plans of one request.

    Keyed by indicator type, value and quoted text, the value is the
    message the quotation comes from. An exception entry is linked to a
    message only when its stored text is one of these quotations.
    """
    sources: dict[tuple[str, str, str], str] = {}
    plans = session.scalars(
        select(DecisionPlan)
        .where(
            DecisionPlan.request_id == request_id,
            DecisionPlan.status == DecisionPlanStatus.APPLIED,
        )
        .order_by(DecisionPlan.created_at, DecisionPlan.id)
        .limit(MAX_ROWS)
    )

    for plan in plans:
        for operation in plan_operations(plan.payload_json):
            if operation.get("action") != "ADD_TO_EXCEPTION_LIST":
                continue

            statement = statement_from_operation(operation)

            if statement is not None:
                sources[
                    (
                        str(operation.get("indicator_type")),
                        str(operation.get("normalized_value")),
                        statement.text,
                    )
                ] = statement.message_id

    return sources


def _plan_notes(
    payload_json: str,
    body_text: str | None,
) -> tuple[PlanOperationNote, ...]:
    """Return the notes of the exceptions and of the flagged blocks."""
    rows = []

    for operation in plan_operations(payload_json):
        action = str(operation.get("action"))
        is_exception = action == "ADD_TO_EXCEPTION_LIST"
        notice = operation_intent_notice(operation, body_text)

        if not is_exception and (notice is None or not notice.warnings):
            continue

        type_value = str(operation.get("indicator_type"))
        rows.append(
            PlanOperationNote(
                action=action,
                value=str(operation.get("normalized_value")),
                type_label=INDICATOR_TYPE_LABELS.get(type_value, type_value),
                is_exception=is_exception,
                statement=statement_from_operation(operation),
                notice=notice,
            )
        )

    return tuple(rows)


def operation_intent_notice(
    operation: dict[str, object],
    body_text: str | None,
) -> IntentNotice | None:
    """Return what the stored message asks for one plan operation.

    The label is computed again from the stored message, never read from
    the payload. None when the message or the indicator is unusable.
    """
    if body_text is None:
        return None

    try:
        indicator = Indicator.from_raw(
            indicator_type=str(operation.get("indicator_type")),
            value=str(operation.get("normalized_value")),
        )
    except IndicatorValidationError:
        return None

    return intent_notice(
        operation.get("action"),
        assess_customer_intent(body_text, indicator),
    )


def plan_operations(payload_json: str) -> list[dict[str, object]]:
    """Return the operations stored in a plan payload, or nothing."""
    try:
        payload = json.loads(payload_json)
    except (ValueError, RecursionError):
        return []

    operations = (
        payload.get("operations") if isinstance(payload, dict) else None
    )

    if not isinstance(operations, list):
        return []

    return [
        operation
        for operation in operations
        if isinstance(operation, dict)
    ]


def as_utc(value: datetime) -> datetime:
    """Interpret SQLite naive datetimes as stored UTC values."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)

    return value.astimezone(UTC)


def _to_request_row(request: ValidationRequest) -> RequestRow:
    """Convert one request to its list row."""
    type_labels = sorted(
        {
            _type_label(link.indicator)
            for link in request.indicator_links
        }
    )

    return RequestRow(
        request_id=request.id,
        customer_id=request.customer_id,
        customer_name=request.customer.name,
        status=request.status.value,
        indicator_count=len(request.indicator_links),
        indicator_types=", ".join(type_labels),
        version=request.version,
        created_at=as_utc(request.created_at),
        message_count=len(request.received_messages),
    )


def _type_label(record: IndicatorRecord) -> str:
    """Return the readable name of an indicator type."""
    value = record.indicator_type.value

    return INDICATOR_TYPE_LABELS.get(value, value)


def sender_authorized(
    session: Session,
    message_id: str,
) -> bool:
    """Return whether the sender was authorized when the message arrived."""
    try:
        validation = validate_stored_message_sender(
            session=session,
            message_id=message_id,
        )
    except MessageSenderValidationError:
        return False

    return validation.result.valid_at_message_time
