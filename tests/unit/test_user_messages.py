"""Internal English errors reach the user only translated into Italian."""

import json
from pathlib import Path

import pytest

from secure_ioc_agent.backend.message_eligibility import MessageEligibilityError
from secure_ioc_agent.backend.plan_application_service import PlanApplicationError
from secure_ioc_agent.cli.agent_outcome import (
    NO_WRITES_LINE,
    UNREADABLE_AUDIT_LINE,
    write_outcome_lines,
)
from secure_ioc_agent.demo.customer_simulator import (
    MODEL_NOT_CONFIGURED_MESSAGE,
    CustomerSimulatorError,
    environment_provider_factory,
)
from secure_ioc_agent.demo.mailbox import MailboxError
from secure_ioc_agent.web.user_messages import GENERIC_MESSAGE, user_message


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (
            MailboxError("outbox/REQ-0007.eml already exists and is never overwritten"),
            ("Nella casella simulata esiste già il file outbox/REQ-0007.eml: i "
            "messaggi non vengono mai sovrascritti."),
        ),
        (
            MessageEligibilityError(
                "Validation request is not open for decisions: CLOSED"
            ),
            "La richiesta non accetta più decisioni: è chiusa.",
        ),
        (
            PlanApplicationError("Decision plan is not approved"),
            "Il piano non è approvato.",
        ),
        (
            ValueError("Plan ID cannot be blank"),
            "ID del piano: valore mancante.",
        ),
    ],
)
def test_known_internal_messages_are_translated(
    error: Exception,
    expected: str,
) -> None:
    assert user_message(error) == expected


def test_tool_error_text_loses_its_prefix_and_keeps_every_part() -> None:
    text = (
        "Error executing tool apply_approved_decision_plan: Approval has "
        "expired; the decision plan is now EXPIRED and a new plan must be "
        "created and approved"
    )

    assert user_message(text) == (
        "L'approvazione è scaduta; il piano è ora scaduto (EXPIRED): va "
        "creato e approvato un nuovo piano."
    )


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            ("Approval has expired; the decision plan is now EXPIRED and a new "
            "plan must be created and approved"),
            ("L'approvazione è scaduta; il piano è ora scaduto (EXPIRED): va "
            "creato e approvato un nuovo piano."),
        ),
        (
            ("Approval was already used; the decision plan is now FAILED and "
            "can never be applied"),
            ("L'approvazione è già stata usata; il piano è ora fallito (FAILED) "
            "e non potrà mai essere applicato."),
        ),
    ],
)
def test_joined_parts_have_no_period_before_semicolon(raw: str, expected: str) -> None:
    assert user_message(raw) == expected
    assert user_message(f"Error executing tool apply_approved_decision_plan: {raw}") == expected


def test_single_part_keeps_its_final_period() -> None:
    assert user_message("Approval has expired") == "L'approvazione è scaduta."


def test_italian_messages_are_kept() -> None:
    message = "Il file di audit contiene già il run ID RUN-1: usare un altro --run-id."

    assert user_message(ValueError(message)) == message


@pytest.mark.parametrize(
    "text",
    [
        "Unexpected internal failure in module x",
        "Tool result contains a non-standard JSON value",
        "",
    ],
)
def test_unknown_english_text_never_reaches_the_user(text: str) -> None:
    assert user_message(RuntimeError(text)) == GENERIC_MESSAGE


def test_missing_model_key_message_names_no_variable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in ("SECURE_IOC_QWEN_BASE_URL", "SECURE_IOC_QWEN_API_KEY"):
        monkeypatch.delenv(name, raising=False)

    with pytest.raises(CustomerSimulatorError) as raised:
        environment_provider_factory("modello")

    assert str(raised.value) == MODEL_NOT_CONFIGURED_MESSAGE
    assert MODEL_NOT_CONFIGURED_MESSAGE == (
        "Modello non configurato: nel terminale da cui si avvia il "
        "simulatore va caricata la chiave del modello (vedi README)"
    )
    assert "SECURE_IOC" not in str(raised.value)


def _event(run_id: str, event: str, tool: str, details: dict[str, object]) -> str:
    return json.dumps(
        {"run_id": run_id, "event": event, "tool_name": tool, "details": details}
    )


def test_run_summary_is_built_from_the_audit_of_the_run(tmp_path: Path) -> None:
    audit = tmp_path / "agent.jsonl"
    audit.write_text(
        "\n".join(
            [
                _event(
                    "RUN-1",
                    "TOOL_RESULT",
                    "get_validation_request",
                    {"status": "SUCCEEDED", "result": {}},
                ),
                _event(
                    "RUN-1",
                    "TOOL_RESULT",
                    "create_decision_plan",
                    {"status": "SUCCEEDED", "result": {"plan_id": "PLAN-0007"}},
                ),
                _event(
                    "RUN-1",
                    "TOOL_ERROR",
                    "apply_approved_decision_plan",
                    {
                        "status": "FAILED",
                        "result": "Error executing tool "
                        "apply_approved_decision_plan: Decision plan is not "
                        "approved",
                    },
                ),
                _event(
                    "RUN-1",
                    "TOOL_RESULT",
                    "apply_approved_decision_plan",
                    {"status": "DENIED"},
                ),
                _event(
                    "RUN-2",
                    "TOOL_RESULT",
                    "create_decision_plan",
                    {"status": "SUCCEEDED", "result": {"plan_id": "PLAN-9999"}},
                ),
            ]
        ),
        encoding="ascii",
    )

    assert write_outcome_lines(audit, "RUN-1") == [
        ("- Creazione del piano: piano PLAN-0007 creato, in attesa di "
        "approvazione dell'operatore."),
        ("- Applicazione del piano: rifiutata dal server: Il piano non è "
        "approvato."),
        ("- Applicazione del piano: negata nel terminale (NEGA): nessuna "
        "modifica."),
    ]
    assert write_outcome_lines(audit, "RUN-3") == [NO_WRITES_LINE]
    assert write_outcome_lines(tmp_path / "missing.jsonl", "RUN-1") == [
        UNREADABLE_AUDIT_LINE
    ]


def test_run_summary_reports_the_closed_request(tmp_path: Path) -> None:
    audit = tmp_path / "agent.jsonl"
    audit.write_text(
        "\n".join(
            [
                _event(
                    "RUN-1",
                    "TOOL_RESULT",
                    "apply_approved_decision_plan",
                    {
                        "status": "SUCCEEDED",
                        "result": {
                            "plan_id": "PLAN-0007",
                            "request_id": "REQ-0004",
                            "request_status": "CLOSED",
                            "request_closed": True,
                        },
                    },
                ),
                _event(
                    "RUN-1",
                    "TOOL_RESULT",
                    "apply_approved_decision_plan",
                    {
                        "status": "SUCCEEDED",
                        "result": {
                            "plan_id": "PLAN-0008",
                            "request_id": "REQ-0005",
                            "request_status": "AWAITING_RESPONSE",
                            "request_closed": False,
                        },
                    },
                ),
            ]
        ),
        encoding="ascii",
    )

    assert write_outcome_lines(audit, "RUN-1") == [
        ("- Applicazione del piano: piano PLAN-0007 applicato alle liste; "
         "richiesta REQ-0004 chiusa: ogni indicatore ha una decisione."),
        "- Applicazione del piano: piano PLAN-0008 applicato alle liste.",
    ]
