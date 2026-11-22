"""Italian summary of the write operations of one agent run.

The final text of the model is free text: it can repeat a tool error in
English or describe an outcome inaccurately. The summary printed by
run_agent is built instead from the audit events of the run, the same
ones the analyst console shows, and translated with ``user_message``.
"""

import json
from pathlib import Path

from secure_ioc_agent.audit.models import AuditEventType
from secure_ioc_agent.web.audit_reader import read_regular_file
from secure_ioc_agent.web.user_messages import user_message

_WRITE_TOOL_LABELS = {
    "create_decision_plan": "Creazione del piano",
    "apply_approved_decision_plan": "Applicazione del piano",
}
_RESULT_EVENTS = frozenset(
    {AuditEventType.TOOL_RESULT.value, AuditEventType.TOOL_ERROR.value}
)
NO_WRITES_LINE = "Nessuna operazione con effetti sui dati."
UNREADABLE_AUDIT_LINE = (
    "Esito non disponibile: il registro di audit non è leggibile."
)


def write_outcome_lines(audit_path: Path, run_id: str) -> list[str]:
    """Return one Italian line per write tool call of the run."""
    try:
        content = read_regular_file(audit_path)
    except OSError:
        return [UNREADABLE_AUDIT_LINE]

    lines: list[str] = []

    for raw_line in content.splitlines():
        try:
            event = json.loads(raw_line)
        except (ValueError, RecursionError):
            continue

        if (
            not isinstance(event, dict)
            or event.get("run_id") != run_id
            or event.get("event") not in _RESULT_EVENTS
        ):
            continue

        tool_name = event.get("tool_name")

        if tool_name not in _WRITE_TOOL_LABELS:
            continue

        details = event.get("details")
        details = details if isinstance(details, dict) else {}
        lines.append(
            f"- {_WRITE_TOOL_LABELS[tool_name]}: "
            f"{_describe(tool_name, details)}"
        )

    return lines or [NO_WRITES_LINE]


def _describe(tool_name: str, details: dict[str, object]) -> str:
    """Describe the outcome of one write tool call."""
    status = details.get("status")
    result = details.get("result")

    if status == "SUCCEEDED":
        plan_id = (
            result.get("plan_id") if isinstance(result, dict) else None
        )
        plan = f"piano {plan_id}" if isinstance(plan_id, str) else "piano"

        if tool_name == "create_decision_plan":
            return f"{plan} creato, in attesa di approvazione dell'operatore."

        request_id = (
            result.get("request_id") if isinstance(result, dict) else None
        )

        if (
            isinstance(result, dict)
            and result.get("request_closed") is True
            and isinstance(request_id, str)
        ):
            return (
                f"{plan} applicato alle liste; richiesta {request_id} "
                "chiusa: ogni indicatore ha una decisione."
            )

        return f"{plan} applicato alle liste."

    if status == "DENIED":
        return "negata nel terminale (NEGA): nessuna modifica."

    text = details.get("content", result)

    return "rifiutata dal server: " + (
        user_message(text) if isinstance(text, str) else user_message("")
    )
