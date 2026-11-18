from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session, sessionmaker

from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.decision_plan_service import (
    create_decision_plan,
)
from secure_ioc_agent.backend.decision_plans import (
    DecisionPlan,
    DecisionPlanStatus,
)
from secure_ioc_agent.backend.decision_validation import (
    CustomerDecisionAction,
    CustomerIndicatorDecision,
    validate_indicator_decisions,
)
from secure_ioc_agent.backend.models import (
    Customer,
    CustomerStatus,
    IndicatorRecord,
    MessageProcessingStatus,
    ProposedAction,
    ReceivedMessage,
    RequestIndicator,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.plan_approvals import (
    PlanApproval,
    PlanApprovalStatus,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.backend.security_lists import (
    BlocklistEntry,
    ExceptionEntry,
)
from secure_ioc_agent.cli.approve_plan import (
    ApprovalCliError,
    load_plan_for_approval,
    run_interactive_approval,
)
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType


def create_test_context(
    tmp_path: Path,
) -> tuple[
    sessionmaker[Session],
    Engine,
    datetime,
]:
    """Create one decision plan awaiting human approval."""
    database_path = tmp_path / "approval-cli-test.db"
    database_url = (
        f"sqlite+pysqlite:///{database_path.as_posix()}"
    )

    engine = create_sqlite_engine(database_url)
    create_database_schema(engine)
    session_factory = create_session_factory(engine)

    current_time = datetime(
        2026,
        11,
        8,
        16,
        0,
        tzinfo=UTC,
    )

    customer = Customer(
        id="CUS-0001",
        name="Resegone Retail S.r.l.",
        status=CustomerStatus.ACTIVE,
    )
    validation_request = ValidationRequest(
        id="REQ-0001",
        customer=customer,
        status=ValidationRequestStatus.AWAITING_RESPONSE,
    )

    indicator = Indicator(
        indicator_type=IndicatorType.IPV4,
        value="203.0.113.18",
    )
    indicator_record = IndicatorRecord.from_indicator(
        record_id="IOC-0001",
        indicator=indicator,
    )

    validation_request.indicator_links.append(
        RequestIndicator(
            indicator=indicator_record,
            proposed_action=ProposedAction.BLOCK,
        )
    )

    message = ReceivedMessage(
        id="MSG-0001",
        validation_request=validation_request,
        sender="security@resegoneretail.example",
        subject="Risposta alla richiesta REQ-0001",
        body_text="Bloccare 203.0.113.18.",
        source_hash="f" * 64,
        received_at=current_time,
        processing_status=MessageProcessingStatus.RECEIVED,
    )

    with session_factory() as session:
        session.add(message)
        session.commit()

        validation_result = validate_indicator_decisions(
            session=session,
            message_id="MSG-0001",
            request_id="REQ-0001",
            decisions=[
                CustomerIndicatorDecision(
                    indicator=indicator,
                    action=CustomerDecisionAction.BLOCK,
                )
            ],
            at_time=current_time,
        )

        create_decision_plan(
            session=session,
            plan_id="PLAN-0001",
            message_id="MSG-0001",
            validation_result=validation_result,
            created_at=current_time,
        )
        session.commit()

    return session_factory, engine, current_time


def test_approves_plan_with_exact_human_input(
    tmp_path: Path,
) -> None:
    session_factory, engine, current_time = (
        create_test_context(tmp_path)
    )
    output_lines: list[str] = []

    details = run_interactive_approval(
        session_factory=session_factory,
        plan_id="PLAN-0001",
        approval_id="APR-0001",
        operator_id="OP-0001",
        decided_at=current_time + timedelta(minutes=10),
        input_function=lambda _: "APPROVA",
        output_function=output_lines.append,
    )

    assert details.status is PlanApprovalStatus.GRANTED
    assert details.expires_at == (
        current_time
        + timedelta(minutes=10, seconds=300)
    )
    assert any(
        "SHA-256 del piano:" in line
        for line in output_lines
    )
    assert any(
        "300 secondi" in line
        for line in output_lines
    )

    with session_factory() as session:
        plan = session.get(
            DecisionPlan,
            "PLAN-0001",
        )
        approval = session.get(
            PlanApproval,
            "APR-0001",
        )

        assert plan is not None
        assert approval is not None
        assert plan.status is DecisionPlanStatus.APPROVED
        assert approval.status is PlanApprovalStatus.GRANTED

    engine.dispose()


def test_denies_plan_with_exact_human_input(
    tmp_path: Path,
) -> None:
    session_factory, engine, current_time = (
        create_test_context(tmp_path)
    )

    details = run_interactive_approval(
        session_factory=session_factory,
        plan_id="PLAN-0001",
        approval_id="APR-0001",
        operator_id="OP-0001",
        decided_at=current_time,
        input_function=lambda _: "NEGA",
        output_function=lambda _: None,
    )

    assert details.status is PlanApprovalStatus.DENIED

    with session_factory() as session:
        plan = session.get(
            DecisionPlan,
            "PLAN-0001",
        )
        approval = session.get(
            PlanApproval,
            "APR-0001",
        )

        assert plan is not None
        assert approval is not None
        assert plan.status is DecisionPlanStatus.DENIED
        assert approval.status is PlanApprovalStatus.DENIED

    engine.dispose()


@pytest.mark.parametrize(
    "invalid_decision",
    [
        "",
        "APPROVA ",
        " APPROVA",
        "approva",
        "SI",
        "YES",
        "NEGA ",
        "nega",
    ],
)
def test_rejects_non_exact_human_input(
    tmp_path: Path,
    invalid_decision: str,
) -> None:
    session_factory, engine, current_time = (
        create_test_context(tmp_path)
    )

    with pytest.raises(
        ApprovalCliError,
        match="exactly APPROVA or NEGA",
    ):
        run_interactive_approval(
            session_factory=session_factory,
            plan_id="PLAN-0001",
            approval_id="APR-0001",
            operator_id="OP-0001",
            decided_at=current_time,
            input_function=lambda _: invalid_decision,
            output_function=lambda _: None,
        )

    with session_factory() as session:
        plan = session.get(
            DecisionPlan,
            "PLAN-0001",
        )
        approval_count = session.scalar(
            select(func.count()).select_from(PlanApproval)
        )

        assert plan is not None
        assert plan.status is (
            DecisionPlanStatus.AWAITING_APPROVAL
        )
        assert approval_count == 0

    engine.dispose()


def test_rejects_tampered_plan_before_prompt(
    tmp_path: Path,
) -> None:
    session_factory, engine, current_time = (
        create_test_context(tmp_path)
    )
    prompt_called = False

    with session_factory() as session:
        plan = session.get(
            DecisionPlan,
            "PLAN-0001",
        )
        assert plan is not None

        plan.payload_json = plan.payload_json.replace(
            "203.0.113.18",
            "198.51.100.24",
        )
        session.commit()

    def unexpected_prompt(_: str) -> str:
        nonlocal prompt_called
        prompt_called = True
        return "APPROVA"

    with pytest.raises(
        ApprovalCliError,
        match="integrity check failed",
    ):
        run_interactive_approval(
            session_factory=session_factory,
            plan_id="PLAN-0001",
            approval_id="APR-0001",
            operator_id="OP-0001",
            decided_at=current_time,
            input_function=unexpected_prompt,
            output_function=lambda _: None,
        )

    assert prompt_called is False

    engine.dispose()


def test_approval_does_not_modify_security_lists(
    tmp_path: Path,
) -> None:
    session_factory, engine, current_time = (
        create_test_context(tmp_path)
    )

    run_interactive_approval(
        session_factory=session_factory,
        plan_id="PLAN-0001",
        approval_id="APR-0001",
        operator_id="OP-0001",
        decided_at=current_time,
        input_function=lambda _: "APPROVA",
        output_function=lambda _: None,
    )

    with session_factory() as session:
        block_count = session.scalar(
            select(func.count()).select_from(BlocklistEntry)
        )
        exception_count = session.scalar(
            select(func.count()).select_from(ExceptionEntry)
        )

        assert block_count == 0
        assert exception_count == 0

    engine.dispose()


def test_loads_verified_plan_summary(
    tmp_path: Path,
) -> None:
    session_factory, engine, _ = create_test_context(
        tmp_path
    )

    with session_factory() as session:
        summary = load_plan_for_approval(
            session=session,
            plan_id="PLAN-0001",
        )

    assert summary.plan_id == "PLAN-0001"
    assert summary.request_id == "REQ-0001"
    assert summary.message_id == "MSG-0001"
    assert summary.customer_id == "CUS-0001"
    assert summary.operation_count == 1
    assert len(summary.payload_hash) == 64

    engine.dispose()

# Console sanitization and identifier format (final review, V8)


def test_display_neutralizes_control_and_bidi_characters() -> None:
    from secure_ioc_agent.backend.decision_plans import (
        DecisionPlanStatus as Status,
    )
    from secure_ioc_agent.cli.approve_plan import (
        PlanApprovalSummary,
        _display_plan,
    )

    # JSON escapes: the decoded quotation contains a real ESC and RLO.
    payload = (
        '{"operations":[{"action":"BLOCK","indicator_type":"ipv4",'
        '"normalized_value":"203.0.113.18","customer_statement":null},'
        '{"action":"ADD_TO_EXCEPTION_LIST","indicator_type":"ipv4",'
        '"normalized_value":"203.0.113.19","customer_statement":'
        '{"message_id":"MSG-0001","text":"ok\\u001b[2J\\u202eevil"}}]}'
    )
    summary = PlanApprovalSummary(
        plan_id="PLAN-0001",
        request_id="REQ-\x1b[31m0001",
        message_id="MSG-\u202e0001",
        customer_id="CUS-0001",
        request_version=1,
        operation_count=1,
        payload_json=payload,
        payload_hash="a" * 64,
        status=Status.AWAITING_APPROVAL,
        created_at=datetime(2026, 11, 8, tzinfo=UTC),
    )
    lines: list[str] = []

    _display_plan(summary=summary, output_function=lines.append)

    text = "\n".join(lines)

    assert "\x1b" not in text
    assert "\u202e" not in text
    assert "REQ-\\u001b[31m0001" in text
    assert "MSG-\\u202e0001" in text
    assert any(
        "Motivazione del cliente (da MSG-0001): «ok\\u001b[2J\\u202eevil»"
        in line
        for line in lines
    )
    assert any(
        line.startswith("- BLOCK ipv4 203.0.113.18")
        for line in lines
    )
    assert "a" * 64 in text


@pytest.mark.parametrize(
    ("approval_id", "operator_id"),
    [
        ("apr-0001", "OP-0001"),
        ("APR-" + "9" * 30, "OP-0001"),
        ("APR\x1b-0001", "OP-0001"),
        ("APR-0001", "OP-\u202e0001"),
        ("APR-0001", "O" * 65),
    ],
)
def test_rejects_malformed_approval_identifiers_before_prompt(
    tmp_path: Path,
    approval_id: str,
    operator_id: str,
) -> None:
    session_factory, engine, current_time = (
        create_test_context(tmp_path)
    )
    prompts: list[str] = []
    lines: list[str] = []

    def record_prompt(prompt: str) -> str:
        prompts.append(prompt)
        return "APPROVA"

    with pytest.raises(ApprovalCliError):
        run_interactive_approval(
            session_factory=session_factory,
            plan_id="PLAN-0001",
            approval_id=approval_id,
            operator_id=operator_id,
            decided_at=current_time + timedelta(minutes=10),
            input_function=record_prompt,
            output_function=lines.append,
        )

    assert prompts == []
    assert lines == []

    with session_factory() as session:
        assert session.scalar(
            select(func.count()).select_from(PlanApproval)
        ) == 0

    engine.dispose()



def test_display_marks_a_plan_in_the_previous_format() -> None:
    """A plan with a model-written reason shows no motivation as quoted."""
    from secure_ioc_agent.backend.decision_plans import (
        DecisionPlanStatus as Status,
    )
    from secure_ioc_agent.cli.approve_plan import (
        PlanApprovalSummary,
        _display_plan,
    )

    payload = (
        '{"operations":[{"action":"ADD_TO_EXCEPTION_LIST",'
        '"indicator_type":"SHA256","normalized_value":"' + "a" * 64 + '",'
        '"reason":"Contatto autorizzato","valid_until":"2026-12-08T00:00:00+00:00"}]}'
    )
    summary = PlanApprovalSummary(
        plan_id="PLAN-0001",
        request_id="REQ-0001",
        message_id="MSG-0001",
        customer_id="CUS-0001",
        request_version=1,
        operation_count=1,
        payload_json=payload,
        payload_hash="a" * 64,
        status=Status.AWAITING_APPROVAL,
        created_at=datetime(2026, 11, 8, tzinfo=UTC),
    )
    lines: list[str] = []

    _display_plan(summary=summary, output_function=lines.append)

    operation_lines = lines[: lines.index("Payload canonico:")]
    assert any(
        "non disponibile (piano in formato precedente" in line
        for line in operation_lines
    )
    assert not any("Contatto autorizzato" in line for line in operation_lines)
