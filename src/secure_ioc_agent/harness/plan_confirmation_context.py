"""Plan details shown to the analyst before creating or applying a plan."""

import json
from collections.abc import Callable, Sequence

from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.audit.models import JsonValue
from secure_ioc_agent.backend.decision_plans import (
    DecisionPlan,
    DecisionPlanStatus,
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
            return _describe_plan_creation(arguments)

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
    arguments: dict[str, JsonValue],
) -> Sequence[str]:
    """Say who chooses the plan ID before a plan is created.

    The ID is not among the parameters shown above: the server assigns
    it in the creation transaction and returns it in the result.
    """
    lines = ["ID del piano: assegnato dal server alla creazione."]

    if "plan_id" in arguments:
        lines.append(
            "ATTENZIONE: il modello ha indicato un plan_id: il server "
            "rifiuterà la chiamata."
        )

    return tuple(lines)


def format_operation_lines(
    operations: object,
) -> list[str]:
    """Return one readable line per stored plan operation.

    The lines contain stored values: callers must pass them through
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

        if operation.get("reason"):
            line += f", motivo: {operation.get('reason')}"

        lines.append(line)

    return lines
