"""Plan details shown to the analyst before creating or applying a plan."""

import json
from collections.abc import Callable, Sequence

from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.audit.models import JsonValue
from secure_ioc_agent.backend.customer_statement import (
    extract_customer_statement,
    statement_from_operation,
)
from secure_ioc_agent.backend.decision_plans import (
    DecisionPlan,
    DecisionPlanStatus,
)
from secure_ioc_agent.backend.models import ReceivedMessage
from secure_ioc_agent.ingestion.indicator import Indicator
from secure_ioc_agent.ingestion.indicator_validator import (
    IndicatorValidationError,
)

ConfirmationContextProvider = Callable[
    [str, dict[str, JsonValue]],
    Sequence[str],
]

APPLY_TOOL_NAME = "apply_approved_decision_plan"
CREATE_TOOL_NAME = "create_decision_plan"


def create_plan_confirmation_context(
    session_factory: sessionmaker[Session],
) -> ConfirmationContextProvider:
    """Return a provider that reads the plan to be applied from the database.

    The application tool receives only identifiers and a hash, so the
    analyst would otherwise confirm without seeing which indicators reach
    which list. The details come from the stored plan, not from the model.
    """

    def describe(
        tool_name: str,
        arguments: dict[str, JsonValue],
    ) -> Sequence[str]:
        if tool_name == CREATE_TOOL_NAME:
            return _describe_plan_creation(session_factory, arguments)

        if tool_name != APPLY_TOOL_NAME:
            return ()

        plan_id = arguments.get("plan_id")

        if not isinstance(plan_id, str):
            return ("ATTENZIONE: il piano da applicare non è indicato.",)

        with session_factory() as session:
            plan = session.get(DecisionPlan, plan_id.strip())

            if plan is None:
                return (f"ATTENZIONE: il piano {plan_id} non esiste.",)

            payload = json.loads(plan.payload_json)
            lines = [
                "Dettagli del piano letti dal database:",
                (
                    f"Piano {plan.id}, stato {plan.status.value}, "
                    f"cliente {plan.customer_id}, richiesta {plan.request_id}, "
                    f"messaggio {plan.message_id}"
                ),
                f"SHA-256 del piano: {plan.payload_hash}",
            ]

            if plan.status is not DecisionPlanStatus.APPROVED:
                # The decision stays with the analyst and the server
                # checks the state anyway: the line only says in advance
                # what the server will answer.
                lines.append(
                    f"ATTENZIONE: il piano è in stato {plan.status.value}: "
                    "il server rifiuterà l'applicazione."
                )

            if arguments.get("approved_payload_hash") != plan.payload_hash:
                lines.append(
                    "ATTENZIONE: l'hash indicato non coincide con quello "
                    "registrato; il backend rifiuterà l'applicazione."
                )

            lines.append(
                "Operazioni che verranno applicate:"
                if plan.status is DecisionPlanStatus.APPROVED
                else "Operazioni del piano (non applicabili):"
            )

        lines.extend(format_operation_lines(payload.get("operations", [])))

        return tuple(lines)

    return describe


def _describe_plan_creation(
    session_factory: sessionmaker[Session],
    arguments: dict[str, JsonValue],
) -> Sequence[str]:
    """Say what the server will add to the plan before it is created.

    The ID is not among the parameters shown above: the server assigns
    it in the creation transaction and returns it in the result. The
    motivation of each exception is the customer's quotation, computed
    here from the stored message with the same extraction the server
    uses, so the analyst reads it before the first APPROVA.
    """
    lines = ["ID del piano: assegnato dal server alla creazione."]

    if "plan_id" in arguments:
        lines.append(
            "ATTENZIONE: il modello ha indicato un plan_id: il server "
            "rifiuterà la chiamata."
        )

    decisions = arguments.get("decisions")
    decision_items = (
        [item for item in decisions if isinstance(item, dict)]
        if isinstance(decisions, list)
        else []
    )

    if any("reason" in item for item in decision_items):
        lines.append(
            "ATTENZIONE: il modello ha scritto una motivazione (campo "
            "reason): il server rifiuterà la chiamata. La motivazione di "
            "un'eccezione è solo la citazione del cliente."
        )

    exceptions = [
        item for item in decision_items if item.get("action") == "EXCEPTION"
    ]

    if exceptions:
        lines.extend(
            _describe_exception_statements(
                session_factory,
                arguments.get("message_id"),
                exceptions,
            )
        )

    return tuple(lines)


def _describe_exception_statements(
    session_factory: sessionmaker[Session],
    message_id: JsonValue,
    exceptions: list[dict[str, JsonValue]],
) -> list[str]:
    """Return the customer's quotation for every proposed exception."""
    if not isinstance(message_id, str):
        return ["ATTENZIONE: il messaggio del cliente non è indicato."]

    with session_factory() as session:
        message = session.get(ReceivedMessage, message_id.strip())
        body_text = message.body_text if message is not None else None
        stored_id = message.id if message is not None else message_id

    if body_text is None:
        return [
            (
                f"ATTENZIONE: il messaggio {message_id} non esiste: il "
                "server rifiuterà la chiamata."
            )
        ]

    lines = ["Eccezioni proposte, con le parole del cliente:"]

    for item in exceptions:
        indicator_type = item.get("indicator_type")
        value = item.get("normalized_value")
        lines.append(f"- EXCEPTION {indicator_type} {value}")

        try:
            if not isinstance(indicator_type, str) or not isinstance(
                value, str
            ):
                raise IndicatorValidationError("not text")

            indicator = Indicator.from_raw(
                indicator_type=indicator_type,
                value=value,
            )
        except IndicatorValidationError:
            lines.append(
                "  ATTENZIONE: indicatore non valido: il server rifiuterà "
                "la chiamata."
            )
            continue

        text = extract_customer_statement(body_text, indicator)

        if text is None:
            lines.append(
                "  ATTENZIONE: indicatore non citato nel messaggio: il "
                "server rifiuterà la chiamata."
            )
            continue

        lines.append(f"  {customer_statement_label(stored_id)}: «{text}»")

    return lines


def customer_statement_label(message_id: str) -> str:
    """Return the heading of a quoted customer motivation."""
    return f"Motivazione del cliente (da {message_id})"


LEGACY_STATEMENT_TEXT = (
    "Motivazione del cliente: non disponibile (piano in formato "
    "precedente: non può essere applicato, va ricreato)"
)


def format_operation_lines(
    operations: object,
) -> list[str]:
    """Return readable lines for every stored plan operation.

    An exception is followed by the customer's quotation stored in the
    plan, or by a notice when the plan uses the previous format. The
    lines contain stored values: callers must pass them through
    printable_for_console before showing them on a terminal.
    """
    lines: list[str] = []

    for operation in operations if isinstance(operations, list) else []:
        if not isinstance(operation, dict):
            continue

        line = (
            f"- {operation.get('action')} "
            f"{operation.get('indicator_type')} "
            f"{operation.get('normalized_value')}"
        )

        if operation.get("valid_until"):
            line += f", scadenza {operation.get('valid_until')}"

        lines.append(line)

        if operation.get("action") != "ADD_TO_EXCEPTION_LIST":
            continue

        statement = statement_from_operation(operation)

        if statement is not None:
            lines.append(
                f"  {customer_statement_label(statement.message_id)}: "
                f"«{statement.text}»"
            )
        else:
            lines.append(f"  {LEGACY_STATEMENT_TEXT}")

    return lines
