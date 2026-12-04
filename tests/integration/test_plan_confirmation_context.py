"""Terminal confirmation built from the database before a plan is created or applied."""
from pathlib import Path

import pytest
from console_helpers import ConsoleEnvironment, create_console_environment
from operator_console_support import PLAN_ID, seed_plan

from secure_ioc_agent.backend.decision_plans import DecisionPlan, DecisionPlanStatus
from secure_ioc_agent.harness.plan_confirmation_context import create_plan_confirmation_context


def set_plan_status(
    environment: ConsoleEnvironment,
    status: DecisionPlanStatus,
) -> None:
    with environment.data_session_factory() as session:
        plan = session.get(DecisionPlan, PLAN_ID)
        assert plan is not None
        plan.status = status
        session.commit()


@pytest.mark.parametrize(
    "status",
    [
        DecisionPlanStatus.APPLIED,
        DecisionPlanStatus.AWAITING_APPROVAL,
        DecisionPlanStatus.DENIED,
        DecisionPlanStatus.EXPIRED,
        DecisionPlanStatus.FAILED,
    ],
)
def test_confirmation_warns_when_the_plan_is_not_approved(
    tmp_path: Path,
    status: DecisionPlanStatus,
) -> None:
    environment = create_console_environment(tmp_path)
    payload_hash = seed_plan(environment)
    set_plan_status(environment, status)
    describe = create_plan_confirmation_context(environment.data_session_factory)

    lines = describe(
        "apply_approved_decision_plan",
        {"plan_id": PLAN_ID, "approved_payload_hash": payload_hash},
    )

    assert (
        f"ATTENZIONE: il piano è in stato {status.value}: "
        "il server rifiuterà l'applicazione."
    ) in lines
    assert "Operazioni che verranno applicate:" not in lines
    assert "Operazioni del piano (non applicabili):" in lines
    assert f"SHA-256 del piano: {payload_hash}" in lines


def test_confirmation_of_an_approved_plan_lists_the_operations(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    payload_hash = seed_plan(environment)
    set_plan_status(environment, DecisionPlanStatus.APPROVED)
    describe = create_plan_confirmation_context(environment.data_session_factory)

    lines = describe(
        "apply_approved_decision_plan",
        {"plan_id": PLAN_ID, "approved_payload_hash": payload_hash},
    )

    assert "Operazioni che verranno applicate:" in lines
    assert not any(line.startswith("ATTENZIONE") for line in lines)
    assert any("203.0.113.18" in line for line in lines)


def test_confirmation_of_plan_creation_says_the_server_assigns_the_id(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    describe = create_plan_confirmation_context(environment.data_session_factory)

    lines = describe(
        "create_decision_plan",
        {"message_id": "MSG-0001", "request_id": "REQ-0001", "decisions": []},
    )

    assert tuple(lines) == (
        "ID del piano: assegnato dal server alla creazione.",
    )


def test_confirmation_of_plan_creation_warns_about_a_model_plan_id(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    describe = create_plan_confirmation_context(environment.data_session_factory)

    lines = describe(
        "create_decision_plan",
        {"plan_id": "PLAN-0001", "message_id": "MSG-0001"},
    )

    assert "ID del piano: assegnato dal server alla creazione." in lines
    assert (
        "ATTENZIONE: il modello ha indicato un plan_id: il server "
        "rifiuterà la chiamata."
    ) in lines
