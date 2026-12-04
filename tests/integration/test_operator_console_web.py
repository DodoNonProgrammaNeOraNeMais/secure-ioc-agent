import html
import io
import json
import re
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from console_helpers import (
    ANALYST_ID,
    ANALYST_PASSWORD,
    OPERATOR_ID,
    OPERATOR_ORIGIN,
    OPERATOR_PASSWORD,
    START_TIME,
    ConsoleEnvironment,
    create_console_environment,
    csrf_from,
    log_in,
    make_client,
    post_form,
)
from fastapi.routing import APIRoute
from markupsafe import escape
from operator_console_support import (
    PLAN_ID,
    SHA256_VALUE,
    decision_form,
    operator_client,
    prepared,
    rejection_reasons,
    seed_plan,
    submit,
)
from sqlalchemy import func, select
from starlette.testclient import TestClient

from secure_ioc_agent.audit.console_audit import (
    APPROVAL_CLI_RUN_ID,
    ConsoleAuditLog,
)
from secure_ioc_agent.audit.jsonl_logger import AuditLoggingError
from secure_ioc_agent.backend.approval_service import (
    PlanApprovalError,
    PlanApprovalExpiredError,
    consume_plan_approval,
)
from secure_ioc_agent.backend.decision_plans import (
    DecisionPlan,
    DecisionPlanStatus,
)
from secure_ioc_agent.backend.models import (
    MessageProcessingStatus,
    ReceivedMessage,
    ValidationRequest,
)
from secure_ioc_agent.backend.operator_accounts import (
    ConsoleKind,
    OperatorAccount,
)
from secure_ioc_agent.backend.plan_application_service import (
    apply_approved_decision_plan,
)
from secure_ioc_agent.backend.plan_approvals import (
    PlanApproval,
    PlanApprovalStatus,
)
from secure_ioc_agent.backend.plan_operations import PlanApplicationError
from secure_ioc_agent.backend.security_lists import BlocklistEntry
from secure_ioc_agent.cli import run_console
from secure_ioc_agent.cli.approve_plan import (
    DEFAULT_AUDIT_LOG,
    ApprovalCliError,
    run_interactive_approval,
)
from secure_ioc_agent.cli.run_agent import agent_run_id
from secure_ioc_agent.mcp_server.input_limits import NEW_IDENTIFIER_PATTERN
from secure_ioc_agent.web.agent_command import AgentCommandStyle
from secure_ioc_agent.web.audit_reader import RUN_ID_PATTERN
from secure_ioc_agent.web.operator_app import (
    MESSAGE_INVALID_HASH_SUFFIX,
    MESSAGE_MISSING_DECISION,
    MESSAGE_MISSING_VERIFICATION,
    MESSAGE_REAUTH,
    create_operator_app,
    new_approval_id,
)
from secure_ioc_agent.web.settings import ConsoleSettings

_APPROVAL_ID_PATTERN = re.compile(r"^APR-[0-9A-F]{16}$")


def stored_state(
    environment: ConsoleEnvironment,
) -> tuple[DecisionPlanStatus, list[PlanApproval]]:
    with environment.data_session_factory() as session:
        plan = session.get(DecisionPlan, PLAN_ID)
        assert plan is not None
        approvals = list(session.scalars(select(PlanApproval)))
        return plan.status, approvals


def assert_nothing_recorded(environment: ConsoleEnvironment) -> None:
    status, approvals = stored_state(environment)

    assert status is DecisionPlanStatus.AWAITING_APPROVAL
    assert approvals == []
    assert not any(
        event["event"] == "PLAN_DECISION_RECORDED"
        for event in environment.audit_events(ConsoleKind.OPERATOR)
    )


def test_operator_pages_require_an_operator_session(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    seed_plan(environment)
    app = environment.operator_app()
    anonymous = make_client(app, OPERATOR_ORIGIN)

    for path in ("/", f"/plans/{PLAN_ID}", f"/plans/{PLAN_ID}/outcome"):
        assert anonymous.get(path).status_code == 303

    analyst = make_client(app, OPERATOR_ORIGIN)

    assert (
        log_in(
            analyst,
            OPERATOR_ORIGIN,
            ANALYST_ID,
            ANALYST_PASSWORD,
        ).status_code
        == 401
    )
    assert analyst.get("/").status_code == 303


def test_list_shows_only_plans_awaiting_approval(tmp_path: Path) -> None:
    environment, client, _ = prepared(tmp_path)

    text = client.get("/").text

    assert "Piani in attesa · 1" in text
    assert f'href="/plans/{PLAN_ID}"' in text
    assert "AWAITING_APPROVAL" in text

    with environment.data_session_factory() as session:
        plan = session.get(DecisionPlan, PLAN_ID)
        assert plan is not None
        plan.status = DecisionPlanStatus.EXPIRED
        session.commit()

    assert "Piani in attesa · 0" in client.get("/").text


def test_detail_shows_stored_operations_hash_and_payload_as_text(
    tmp_path: Path,
) -> None:
    environment, client, payload_hash = prepared(tmp_path)

    with environment.data_session_factory() as session:
        plan = session.get(DecisionPlan, PLAN_ID)
        assert plan is not None
        payload_json = plan.payload_json

    text = client.get(f"/plans/{PLAN_ID}").text

    assert "203.0.113.18" in text
    assert SHA256_VALUE in text
    assert ">ADD_TO_BLOCKLIST</span>" in text
    assert ">ADD_TO_EXCEPTION_LIST</span>" in text
    assert f"{payload_hash[:-8]}<strong>{payload_hash[-8:]}</strong>" in text
    assert "<script" not in text.lower()
    assert "<img" not in text.lower()
    assert "&lt;script&gt;alert(&#39;cliente&#39;)" in text
    assert "&lt;img src=x onerror=alert(&#39;motivo&#39;)&gt;" in text
    assert (
        '<span class="statement-source">Motivazione del cliente '
        "(da MSG-0001)</span>"
    ) in text
    assert (
        f'<q class="statement-text">Eccezione per {SHA256_VALUE}: '
        "&lt;img src=x onerror=alert(&#39;motivo&#39;)&gt;.</q>"
    ) in text
    assert payload_json.replace("&", "&amp;").replace("<", "&lt;").replace(
        ">", "&gt;"
    ).replace("'", "&#39;").replace('"', "&#34;") in text
    assert f"Password di {OPERATOR_ID}" in text
    assert 'name="operator_id"' not in text
    assert 'name="approval_id"' not in text


def test_approval_is_recorded_like_the_cli(tmp_path: Path) -> None:
    environment, client, payload_hash = prepared(tmp_path)
    form = decision_form(client)
    form["operator_id"] = "OP-INTRUSO"
    form["approval_id"] = "APR-SCELTO"
    form["decided_at"] = "2020-01-01T00:00:00+00:00"

    # The operator reads the plan for four minutes before deciding.
    environment.clock.advance(minutes=4)
    decided_at = environment.clock()

    response = submit(client, form)

    assert response.status_code == 303
    assert response.headers["location"] == f"/plans/{PLAN_ID}/outcome"

    status, approvals = stored_state(environment)

    assert status is DecisionPlanStatus.APPROVED
    assert len(approvals) == 1

    approval = approvals[0]

    assert approval.status is PlanApprovalStatus.GRANTED
    assert approval.operator_id == OPERATOR_ID
    assert approval.plan_id == PLAN_ID
    assert approval.payload_hash == payload_hash
    assert _APPROVAL_ID_PATTERN.fullmatch(approval.id)
    assert NEW_IDENTIFIER_PATTERN.fullmatch(approval.id)
    assert approval.created_at == decided_at.replace(tzinfo=None)
    assert approval.expires_at == (
        decided_at + timedelta(seconds=300)
    ).replace(tzinfo=None)

    recorded = [
        event
        for event in environment.audit_events(ConsoleKind.OPERATOR)
        if event["event"] == "PLAN_DECISION_RECORDED"
    ]

    assert len(recorded) == 1
    assert recorded[0]["success"] is True
    assert recorded[0]["details"] == {
        "channel": "CONSOLE",
        "operator_id": OPERATOR_ID,
        "plan_id": PLAN_ID,
        "approval_id": approval.id,
        "payload_hash": payload_hash,
        "decision": "GRANTED",
        "decided_at": decided_at.isoformat(),
        "expires_at": (decided_at + timedelta(seconds=300)).isoformat(),
    }

    outcome = client.get(f"/plans/{PLAN_ID}/outcome").text

    assert "Approvazione registrata" in outcome
    assert approval.id in outcome
    assert OPERATOR_ID in outcome
    assert "tra 5:00" in outcome
    assert "secure_ioc_agent.cli.run_agent" in outcome
    assert (
        f"Applica il piano {PLAN_ID} con l&#39;approval {approval.id} "
        f"e hash {payload_hash}" in outcome
    )
    assert payload_hash in outcome
    assert "&lt;database&gt;" not in outcome
    assert "&lt;RUN-ID&gt;" not in outcome

    environment.clock.advance(seconds=61)
    assert "tra 3:59" in client.get(f"/plans/{PLAN_ID}/outcome").text


def test_denial_is_recorded_without_the_verification_box(
    tmp_path: Path,
) -> None:
    environment, client, _ = prepared(tmp_path)

    response = submit(client, decision_form(client, "NEGA", verified=False))

    assert response.status_code == 303

    status, approvals = stored_state(environment)

    assert status is DecisionPlanStatus.DENIED
    assert [approval.status for approval in approvals] == [
        PlanApprovalStatus.DENIED
    ]
    assert approvals[0].operator_id == OPERATOR_ID

    events = environment.audit_events(ConsoleKind.OPERATOR)
    details = events[-1]["details"]

    assert events[-1]["event"] == "PLAN_DECISION_RECORDED"
    assert isinstance(details, dict)
    assert details["decision"] == "DENIED"

    outcome = client.get(f"/plans/{PLAN_ID}/outcome").text

    assert "Diniego registrato" in outcome
    assert "run_agent" not in outcome
    assert "SHA-256 del piano" in outcome
    assert "approvato" not in outcome


@pytest.mark.parametrize(
    ("changes", "status_code", "reason"),
    [
        ({"hash_suffix": "00000000"}, 409, "HASH_MISMATCH"),
        ({"hash_suffix": ""}, 400, "INVALID_HASH_SUFFIX"),
        ({"hash_suffix": "zzzzzzzz"}, 400, "INVALID_HASH_SUFFIX"),
        ({"hash_suffix": "a" * 64}, 400, None),
        ({"displayed_hash": "0" * 64}, 409, "PLAN_CHANGED"),
        ({"displayed_hash": ""}, 400, "INVALID_FORM"),
        ({"decision": ""}, 400, "MISSING_DECISION"),
        ({"decision": "approva"}, 400, "MISSING_DECISION"),
        ({"decision": "SI"}, 400, "MISSING_DECISION"),
        ({"verified": ""}, 400, "MISSING_VERIFICATION"),
        ({"verified": "off"}, 400, "MISSING_VERIFICATION"),
    ],
)
def test_invalid_decisions_record_nothing(
    tmp_path: Path,
    changes: dict[str, str],
    status_code: int,
    reason: str | None,
) -> None:
    # reason None: the field exceeds its maximum length and the request
    # is refused before reaching the decision code.
    environment, client, _ = prepared(tmp_path)
    form = decision_form(client)
    form.update(changes)

    response = submit(client, form)

    assert response.status_code == status_code
    assert "Nessuna decisione" in response.text or status_code == 400
    assert_nothing_recorded(environment)
    assert rejection_reasons(environment) == (
        [reason] if reason is not None else []
    )

    with environment.auth_session_factory() as session:
        account = session.get(OperatorAccount, OPERATOR_ID)
        assert account is not None
        assert account.failed_attempts == 0


def test_wrong_password_records_nothing_and_counts_as_failed_attempt(
    tmp_path: Path,
) -> None:
    environment, client, _ = prepared(tmp_path)

    response = submit(
        client,
        decision_form(client, password="password-sbagliata-01"),
    )

    assert response.status_code == 403
    assert "Password non valida" in response.text
    assert_nothing_recorded(environment)
    assert rejection_reasons(environment) == ["PASSWORD_CHECK_FAILED"]

    with environment.auth_session_factory() as session:
        account = session.get(OperatorAccount, OPERATOR_ID)
        assert account is not None
        assert account.failed_attempts == 1

    failed = [
        event["details"]
        for event in environment.audit_events(ConsoleKind.OPERATOR)
        if event["event"] == "LOGIN_FAILED"
    ]

    assert failed == [
        {
            "console": "OPERATOR",
            "reason": "WRONG_CREDENTIAL",
            "during_session": True,
            "user_id": OPERATOR_ID,
        }
    ]
    assert "password-sbagliata-01" not in environment.audit_text(
        ConsoleKind.OPERATOR
    )


def test_five_wrong_passwords_lock_the_operator_and_end_the_session(
    tmp_path: Path,
) -> None:
    environment, client, _ = prepared(tmp_path)

    for _ in range(5):
        form = decision_form(client, password="password-sbagliata-01")
        assert submit(client, form).status_code == 403

    assert client.get("/").status_code == 303
    assert_nothing_recorded(environment)

    names = [
        event["event"]
        for event in environment.audit_events(ConsoleKind.OPERATOR)
    ]

    assert names.count("ACCOUNT_LOCKED") == 1
    assert (
        log_in(
            client,
            OPERATOR_ORIGIN,
            OPERATOR_ID,
            OPERATOR_PASSWORD,
        ).status_code
        == 401
    )


@pytest.mark.parametrize("token", [None, "", "0" * 64])
def test_decision_without_valid_csrf_token_records_nothing(
    tmp_path: Path,
    token: str | None,
) -> None:
    environment, client, _ = prepared(tmp_path)
    form = decision_form(client)

    if token is None:
        form.pop("csrf_token")
    else:
        form["csrf_token"] = token

    assert submit(client, form).status_code == 403
    assert_nothing_recorded(environment)


def test_csrf_token_of_the_analyst_console_is_not_accepted(
    tmp_path: Path,
) -> None:
    environment, client, _ = prepared(tmp_path)
    analyst = make_client(
        environment.analyst_app(),
        "http://127.0.0.1:8801",
    )
    log_in(analyst, "http://127.0.0.1:8801", OPERATOR_ID, OPERATOR_PASSWORD)
    form = decision_form(client)
    form["csrf_token"] = csrf_from(analyst.get("/"))

    assert submit(client, form).status_code == 403
    assert_nothing_recorded(environment)


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": "http://evil.example"},
        {"Origin": "http://127.0.0.1:8801"},
        {"Origin": "null"},
        {},
    ],
)
def test_decision_from_a_foreign_origin_records_nothing(
    tmp_path: Path,
    headers: dict[str, str],
) -> None:
    environment, client, _ = prepared(tmp_path)

    response = client.post(
        f"/plans/{PLAN_ID}/decision",
        data=decision_form(client),
        headers=headers,
    )

    assert response.status_code == 403
    assert_nothing_recorded(environment)


def test_decision_with_a_foreign_host_records_nothing(
    tmp_path: Path,
) -> None:
    environment, client, _ = prepared(tmp_path)

    response = client.post(
        f"/plans/{PLAN_ID}/decision",
        data=decision_form(client),
        headers={"Origin": OPERATOR_ORIGIN, "Host": "evil.example:8802"},
    )

    assert response.status_code == 400
    assert_nothing_recorded(environment)


def test_decision_is_never_accepted_via_get(tmp_path: Path) -> None:
    environment, client, _ = prepared(tmp_path)

    response = client.get(
        f"/plans/{PLAN_ID}/decision",
        params=decision_form(client),
    )

    assert response.status_code == 405
    assert_nothing_recorded(environment)


def test_second_decision_on_the_same_plan_is_refused(tmp_path: Path) -> None:
    environment, client, _ = prepared(tmp_path)
    first_form = decision_form(client)
    second_form = dict(first_form)
    second_form["decision"] = "NEGA"

    assert submit(client, first_form).status_code == 303

    second = submit(client, second_form)

    assert second.status_code == 409
    assert "Nessuna decisione" in second.text

    status, approvals = stored_state(environment)

    assert status is DecisionPlanStatus.APPROVED
    assert len(approvals) == 1
    assert approvals[0].status is PlanApprovalStatus.GRANTED
    assert rejection_reasons(environment) == ["PLAN_NOT_AWAITING"]

    detail = client.get(f"/plans/{PLAN_ID}").text

    assert "Decisione già registrata" in detail
    assert 'name="password"' not in detail


@pytest.mark.parametrize(
    "new_status",
    [
        DecisionPlanStatus.APPROVED,
        DecisionPlanStatus.DENIED,
        DecisionPlanStatus.APPLIED,
        DecisionPlanStatus.EXPIRED,
        DecisionPlanStatus.FAILED,
    ],
)
def test_plan_no_longer_awaiting_is_refused(
    tmp_path: Path,
    new_status: DecisionPlanStatus,
) -> None:
    environment, client, _ = prepared(tmp_path)
    form = decision_form(client)

    with environment.data_session_factory() as session:
        plan = session.get(DecisionPlan, PLAN_ID)
        assert plan is not None
        plan.status = new_status
        session.commit()

    response = submit(client, form)

    assert response.status_code == 409

    status, approvals = stored_state(environment)

    assert status is new_status
    assert approvals == []
    assert 'name="password"' not in client.get(f"/plans/{PLAN_ID}").text


def test_plan_changed_after_being_shown_is_refused(tmp_path: Path) -> None:
    environment, client, _ = prepared(tmp_path)
    form = decision_form(client)

    with environment.data_session_factory() as session:
        plan = session.get(DecisionPlan, PLAN_ID)
        assert plan is not None
        plan.payload_json = plan.payload_json.replace(
            "203.0.113.18",
            "203.0.113.99",
        )
        session.commit()

    response = submit(client, form)

    assert response.status_code == 409
    assert_nothing_recorded(environment)

    detail = client.get(f"/plans/{PLAN_ID}").text

    assert "non supera il controllo di integrità" in detail
    assert 'name="password"' not in detail


def test_stale_request_version_is_refused(tmp_path: Path) -> None:
    environment, client, _ = prepared(tmp_path)
    form = decision_form(client)

    with environment.data_session_factory() as session:
        request = session.get(ValidationRequest, "REQ-0001")
        assert request is not None
        request.version += 1
        session.commit()

    assert submit(client, form).status_code == 409
    assert_nothing_recorded(environment)


def test_unknown_plan(tmp_path: Path) -> None:
    environment, client, _ = prepared(tmp_path)
    form = decision_form(client)

    assert client.get("/plans/PLAN-9999").status_code == 404
    assert client.get("/plans/PLAN-9999/outcome").status_code == 404
    assert client.get(f"/plans/{PLAN_ID}/outcome").status_code == 404
    assert client.get("/plans/" + "A" * 65).status_code == 400
    assert client.get("/plans/PLAN%00").status_code == 400
    assert (
        post_form(
            client,
            "/plans/PLAN-9999/decision",
            form,
            OPERATOR_ORIGIN,
        ).status_code
        == 404
    )
    assert_nothing_recorded(environment)


def test_decision_is_rolled_back_when_audit_cannot_be_written(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    environment = create_console_environment(tmp_path)
    seed_plan(environment)
    client = TestClient(
        environment.operator_app(),
        base_url=OPERATOR_ORIGIN,
        follow_redirects=False,
        raise_server_exceptions=False,
    )
    log_in(client, OPERATOR_ORIGIN, OPERATOR_ID, OPERATOR_PASSWORD)
    form = decision_form(client)

    def failing_record(*args: object, **kwargs: object) -> None:
        raise AuditLoggingError("Audit event could not be written")

    monkeypatch.setattr(
        "secure_ioc_agent.web.operator_app.record_plan_decision",
        failing_record,
    )

    response = submit(client, form)

    assert response.status_code == 503
    assert_nothing_recorded(environment)


def approve_through_console(
    tmp_path: Path,
) -> tuple[ConsoleEnvironment, PlanApproval]:
    environment = create_console_environment(tmp_path)
    seed_plan(environment, with_exception=False)
    client = operator_client(environment)

    assert submit(client, decision_form(client)).status_code == 303

    _, approvals = stored_state(environment)
    return environment, approvals[0]


def test_console_approval_can_be_applied_once_within_the_ttl(
    tmp_path: Path,
) -> None:
    environment, approval = approve_through_console(tmp_path)
    environment.clock.advance(seconds=299)

    with environment.data_session_factory() as session:
        result = apply_approved_decision_plan(
            session=session,
            plan_id=PLAN_ID,
            approval_id=approval.id,
            approved_payload_hash=approval.payload_hash,
            applied_at=environment.clock(),
        )
        session.commit()

    assert result.approval_id == approval.id

    with environment.data_session_factory() as session:
        stored = session.get(PlanApproval, approval.id)
        assert stored is not None
        assert stored.status is PlanApprovalStatus.USED
        assert (
            session.scalar(select(func.count()).select_from(BlocklistEntry))
            == 1
        )

        with pytest.raises(PlanApplicationError):
            apply_approved_decision_plan(
                session=session,
                plan_id=PLAN_ID,
                approval_id=approval.id,
                approved_payload_hash=approval.payload_hash,
                applied_at=environment.clock(),
            )

        with pytest.raises(PlanApprovalError, match="already used"):
            consume_plan_approval(
                session=session,
                approval_id=approval.id,
                plan_id=PLAN_ID,
                approved_payload_hash=approval.payload_hash,
                consumed_at=environment.clock(),
            )

        assert (
            session.scalar(select(func.count()).select_from(BlocklistEntry))
            == 1
        )


def test_console_approval_expires_after_three_hundred_seconds(
    tmp_path: Path,
) -> None:
    environment, approval = approve_through_console(tmp_path)
    environment.clock.advance(seconds=300)

    with (
        environment.data_session_factory() as session,
        pytest.raises(PlanApprovalExpiredError),
    ):
        apply_approved_decision_plan(
            session=session,
            plan_id=PLAN_ID,
            approval_id=approval.id,
            approved_payload_hash=approval.payload_hash,
            applied_at=environment.clock(),
        )

    with environment.data_session_factory() as session:
        assert (
            session.scalar(select(func.count()).select_from(BlocklistEntry))
            == 0
        )

    client = operator_client(environment)
    outcome = client.get(f"/plans/{PLAN_ID}/outcome").text

    assert "Approvazione scaduta" in outcome
    assert "run_agent" not in outcome


def test_console_never_changes_the_security_lists(tmp_path: Path) -> None:
    environment, _ = approve_through_console(tmp_path)

    with environment.data_session_factory() as session:
        assert (
            session.scalar(select(func.count()).select_from(BlocklistEntry))
            == 0
        )
        message = session.get(ReceivedMessage, "MSG-0001")
        assert message is not None
        assert message.processing_status is MessageProcessingStatus.RECEIVED


def test_operator_console_state_changing_routes(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    unsafe_routes: set[tuple[str, str]] = set()

    for route in environment.operator_app().routes:
        if not isinstance(route, APIRoute):
            continue

        for method in route.methods or set():
            if method not in {"GET", "HEAD"}:
                unsafe_routes.add((method, route.path))

    assert unsafe_routes == {
        ("POST", "/login"),
        ("POST", "/logout"),
        ("POST", "/plans/{plan_id}/decision"),
    }


def test_generated_approval_ids_are_valid_and_distinct() -> None:
    identifiers = {new_approval_id() for _ in range(500)}

    assert len(identifiers) == 500
    assert all(
        _APPROVAL_ID_PATTERN.fullmatch(identifier)
        and NEW_IDENTIFIER_PATTERN.fullmatch(identifier)
        for identifier in identifiers
    )


def cli_audit(tmp_path: Path) -> ConsoleAuditLog:
    return ConsoleAuditLog(
        tmp_path / "logs" / "approve-plan.jsonl",
        run_id=APPROVAL_CLI_RUN_ID,
    )


def test_approval_cli_writes_the_same_audit_event(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    payload_hash = seed_plan(environment)
    decided_at = START_TIME + timedelta(minutes=3)

    details = run_interactive_approval(
        session_factory=environment.data_session_factory,
        plan_id=PLAN_ID,
        approval_id="APR-0001",
        operator_id="OP-0001",
        decided_at=decided_at,
        input_function=lambda _: "APPROVA",
        output_function=lambda _: None,
        audit_log=cli_audit(tmp_path),
    )

    assert details.status is PlanApprovalStatus.GRANTED

    lines = (
        (tmp_path / "logs" / "approve-plan.jsonl")
        .read_text(encoding="ascii")
        .splitlines()
    )

    assert len(lines) == 1

    event = json.loads(lines[0])

    assert event["event"] == "PLAN_DECISION_RECORDED"
    assert event["run_id"] == "CLI-APPROVE-PLAN"
    assert event["success"] is True
    assert event["details"] == {
        "channel": "CLI",
        "operator_id": "OP-0001",
        "plan_id": PLAN_ID,
        "approval_id": "APR-0001",
        "payload_hash": payload_hash,
        "decision": "GRANTED",
        "decided_at": decided_at.isoformat(),
        "expires_at": (decided_at + timedelta(seconds=300)).isoformat(),
    }


def test_approval_cli_audits_denials_too(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    seed_plan(environment)

    run_interactive_approval(
        session_factory=environment.data_session_factory,
        plan_id=PLAN_ID,
        approval_id="APR-0001",
        operator_id="OP-0001",
        decided_at=START_TIME,
        input_function=lambda _: "NEGA",
        output_function=lambda _: None,
        audit_log=cli_audit(tmp_path),
    )

    text = (tmp_path / "logs" / "approve-plan.jsonl").read_text(
        encoding="ascii"
    )

    assert '"decision":"DENIED"' in text


def test_approval_cli_writes_no_event_for_a_refused_decision(
    tmp_path: Path,
) -> None:
    environment = create_console_environment(tmp_path)
    seed_plan(environment)

    with pytest.raises(ApprovalCliError):
        run_interactive_approval(
            session_factory=environment.data_session_factory,
            plan_id=PLAN_ID,
            approval_id="APR-0001",
            operator_id="OP-0001",
            decided_at=START_TIME,
            input_function=lambda _: "forse",
            output_function=lambda _: None,
            audit_log=cli_audit(tmp_path),
        )

    assert not (tmp_path / "logs" / "approve-plan.jsonl").exists()
    assert_nothing_recorded(environment)


def test_approval_cli_rolls_back_when_audit_cannot_be_written(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    environment = create_console_environment(tmp_path)
    seed_plan(environment)

    def failing_write(self: object, event: object) -> None:
        raise AuditLoggingError("Audit event could not be written")

    monkeypatch.setattr(
        "secure_ioc_agent.audit.jsonl_logger.JsonlAuditLogger.write",
        failing_write,
    )

    with pytest.raises(AuditLoggingError):
        run_interactive_approval(
            session_factory=environment.data_session_factory,
            plan_id=PLAN_ID,
            approval_id="APR-0001",
            operator_id="OP-0001",
            decided_at=START_TIME,
            input_function=lambda _: "APPROVA",
            output_function=lambda _: None,
            audit_log=cli_audit(tmp_path),
        )

    status, approvals = stored_state(environment)

    assert status is DecisionPlanStatus.AWAITING_APPROVAL
    assert approvals == []


def test_approval_cli_main_always_audits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from secure_ioc_agent.cli import approve_plan

    environment = create_console_environment(tmp_path)
    seed_plan(environment)
    audit_path = tmp_path / "cli-logs" / "decisioni.jsonl"

    assert DEFAULT_AUDIT_LOG == "logs/approve-plan.jsonl"

    monkeypatch.setattr(
        "sys.argv",
        [
            "approve_plan",
            "--database",
            str(environment.database_path),
            "--plan-id",
            PLAN_ID,
            "--approval-id",
            "APR-0001",
            "--operator-id",
            "OP-0001",
            "--audit-log",
            str(audit_path),
        ],
    )
    monkeypatch.setattr("sys.stdin", io.StringIO("APPROVA\n"))

    approve_plan.main()

    text = audit_path.read_text(encoding="ascii")

    assert '"event":"PLAN_DECISION_RECORDED"' in text
    assert '"approval_id":"APR-0001"' in text
    assert '"channel":"CLI"' in text


def test_outcome_shows_the_powershell_command_by_default(tmp_path: Path) -> None:
    _environment, client, _payload_hash = prepared(tmp_path)
    assert submit(client, decision_form(client)).status_code == 303

    outcome = client.get(f"/plans/{PLAN_ID}/outcome").text

    assert "Comando per l'agente (PowerShell)" in outcome
    assert "python -m secure_ioc_agent.cli.run_agent `" in outcome
    assert "docker compose" not in outcome


def test_outcome_shows_one_docker_line_when_configured(tmp_path: Path) -> None:
    environment = create_console_environment(tmp_path)
    payload_hash = seed_plan(environment)
    client = make_client(
        environment.operator_app(
            agent_command_style=AgentCommandStyle.DOCKER,
            agent_database="/data/console-demo.db",
            agent_log_directory="/data/logs",
        ),
        OPERATOR_ORIGIN,
    )
    assert log_in(client, OPERATOR_ORIGIN, OPERATOR_ID, OPERATOR_PASSWORD).status_code == 303
    assert submit(client, decision_form(client)).status_code == 303

    outcome = client.get(f"/plans/{PLAN_ID}/outcome").text
    command = re.search(r'<pre class="terminal">(.*?)</pre>', outcome, re.DOTALL)

    assert "Comando per l'agente (Docker)" in outcome
    assert command is not None
    assert "\n" not in command.group(1)
    assert command.group(1).startswith(
        "docker compose run --rm console-agent --audit-log /data/logs/agent-PLAN-0001-"
    )
    assert f"e hash {payload_hash}&#34;" in command.group(1)
    assert "run_agent" not in outcome
    assert "PowerShell" not in outcome


@pytest.mark.parametrize(
    ("changes", "reason", "message"),
    [
        ({"verified": ""}, "MISSING_VERIFICATION", MESSAGE_MISSING_VERIFICATION),
        ({"hash_suffix": ""}, "INVALID_HASH_SUFFIX", MESSAGE_INVALID_HASH_SUFFIX),
        ({"hash_suffix": "1234567"}, "INVALID_HASH_SUFFIX", MESSAGE_INVALID_HASH_SUFFIX),
        ({"hash_suffix": "zzzzzzzz"}, "INVALID_HASH_SUFFIX", MESSAGE_INVALID_HASH_SUFFIX),
        ({"decision": ""}, "MISSING_DECISION", MESSAGE_MISSING_DECISION),
    ],
)
def test_incomplete_decision_gets_a_specific_message(
    tmp_path: Path,
    changes: dict[str, str],
    reason: str,
    message: str,
) -> None:
    environment, client, _ = prepared(tmp_path)
    form = decision_form(client)
    form.update(changes)

    response = submit(client, form)

    assert response.status_code == 400
    assert str(escape(message)) in response.text
    assert "servono la scelta" not in response.text
    assert rejection_reasons(environment) == [reason]


def test_form_checks_still_come_before_the_password(tmp_path: Path) -> None:
    environment, client, _ = prepared(tmp_path)
    form = decision_form(client, password="sbagliata", verified=False)

    response = submit(client, form)

    assert str(escape(MESSAGE_MISSING_VERIFICATION)) in response.text
    assert rejection_reasons(environment) == ["MISSING_VERIFICATION"]

    response = submit(client, decision_form(client, password="sbagliata"))

    assert response.status_code == 403
    assert str(escape(MESSAGE_REAUTH)) in response.text
    assert rejection_reasons(environment)[-1] == "PASSWORD_CHECK_FAILED"


_TERMINAL_PATTERN = re.compile(r'<pre class="terminal">(.*?)</pre>', re.DOTALL)


def operator_app_with_paths(
    environment: ConsoleEnvironment,
    database: str,
    log_directory: str,
) -> TestClient:
    app = create_operator_app(
        settings=ConsoleSettings(kind=ConsoleKind.OPERATOR, port=8802),
        auth_session_factory=environment.auth_session_factory,
        data_session_factory=environment.data_session_factory,
        audit_log=environment.audit_log(ConsoleKind.OPERATOR),
        clock=environment.clock,
        agent_database=database,
        agent_log_directory=log_directory,
    )
    client = make_client(app, OPERATOR_ORIGIN)
    log_in(client, OPERATOR_ORIGIN, OPERATOR_ID, OPERATOR_PASSWORD)
    return client


def approved_outcome(
    tmp_path: Path,
    database: str,
    log_directory: str,
) -> tuple[str, str, str]:
    environment = create_console_environment(tmp_path)
    payload_hash = seed_plan(environment)
    client = operator_app_with_paths(environment, database, log_directory)
    environment.clock.advance(minutes=4, seconds=7)

    assert submit(client, decision_form(client)).status_code == 303

    outcome = client.get(f"/plans/{PLAN_ID}/outcome").text
    match = re.search(r"APR-[0-9A-F]{16}", outcome)
    assert match is not None
    return outcome, payload_hash, match.group(0)


def test_outcome_shows_a_ready_command_with_the_console_paths(
    tmp_path: Path,
) -> None:
    outcome, payload_hash, approval_id = approved_outcome(
        tmp_path,
        database=r"data\secure-ioc-agent.db",
        log_directory="logs",
    )
    match = _TERMINAL_PATTERN.search(outcome)

    assert match is not None
    assert html.unescape(match.group(1)) == "\n".join(
        [
            "python -m secure_ioc_agent.cli.run_agent `",
            r"  --database 'data\secure-ioc-agent.db' `",
            r"  --audit-log 'logs\agent-PLAN-0001-180407.jsonl' `",
            "  --run-id AGENT-PLAN-0001-180407 `",
            (
                f'  --request "Applica il piano {PLAN_ID} con l\'approval '
                f'{approval_id} e hash {payload_hash}"'
            ),
        ]
    )
    assert "&lt;" not in match.group(1)
    assert "Eseguire il comando entro il tempo indicato." in outcome
    assert "SECURE_IOC_QWEN" not in outcome
    assert "<button" not in outcome.split("<main", 1)[1]
    assert "<script" not in outcome.lower()


def test_generated_run_id_is_accepted_by_run_agent(tmp_path: Path) -> None:
    outcome, _, _ = approved_outcome(tmp_path, "ioc.db", "logs")
    match = re.search(r"--run-id (\S+) `", html.unescape(outcome))

    assert match is not None

    run_id = match.group(1)

    assert agent_run_id(run_id) == run_id
    assert RUN_ID_PATTERN.fullmatch(run_id) is not None
    assert not run_id.upper().startswith(("CONSOLE-", "CLI-"))


def test_command_paths_are_quoted_as_powershell_literals(
    tmp_path: Path,
) -> None:
    outcome, _, _ = approved_outcome(
        tmp_path,
        database="C:\\dati\\l'archivio $env:X `n\u2019\\ioc.db",
        log_directory="D:\\log di prova\\",
    )
    text = html.unescape(outcome)

    assert (
        "  --database 'C:\\dati\\l''archivio $env:X `n\u2019\u2019\\ioc.db' `"
        in text
    )
    assert (
        "  --audit-log 'D:\\log di prova\\agent-PLAN-0001-180407.jsonl' `"
        in text
    )


def test_run_console_passes_its_own_paths_to_the_operator_console(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    environment = create_console_environment(tmp_path)
    captured: dict[str, Any] = {}

    def fake_operator_app(**kwargs: Any) -> object:
        captured.update(kwargs)
        return object()

    monkeypatch.setattr(run_console, "create_operator_app", fake_operator_app)
    run_console.build_console_app(
        kind=ConsoleKind.OPERATOR,
        database=str(environment.database_path),
        auth_database=str(tmp_path / "auth.db"),
        log_directory=str(environment.log_directory),
        port=8802,
    )

    assert captured["agent_database"] == str(environment.database_path)
    assert captured["agent_log_directory"] == str(environment.log_directory)


def test_plan_detail_shows_the_linked_message_and_citations(
    tmp_path: Path,
) -> None:
    environment, client, _ = prepared(tmp_path)

    with environment.data_session_factory() as session:
        message = session.get(ReceivedMessage, "MSG-0001")
        assert message is not None
        # After the plan was created, the stored text loses the hash and
        # gains a bidirectional override: the page must say so.
        message.body_text = "Bloccare 203[.]0.113.18 \u202e<b>subito</b>"
        session.commit()

    text = client.get(f"/plans/{PLAN_ID}").text

    assert "Risposta del cliente · MSG-0001" in text
    assert "security@cliente.example" in text
    assert ">autorizzato</span>" in text
    assert "Risposta alla richiesta REQ-0001" in text
    assert "16/11/2026 16:00 UTC" in text
    assert "\u202e" not in text
    assert "\\u202e&lt;b&gt;subito&lt;/b&gt;" in text
    assert "<b>" not in text

    rows = text.split("<tbody>", 1)[1].split("</tbody>", 1)[0].split("<tr>")[1:]
    ipv4_row = next(row for row in rows if "203.0.113.18" in row)
    sha_row = next(row for row in rows if SHA256_VALUE in row)

    assert ">BLOCK</span>" in ipv4_row
    assert ">citato</span>" in ipv4_row
    assert ">REVIEW</span>" in sha_row
    assert ">non citato</span>" in sha_row


def test_plan_detail_shows_the_verification_code(tmp_path: Path) -> None:
    _, client, payload_hash = prepared(tmp_path)

    text = client.get(f"/plans/{PLAN_ID}").text

    assert (
        f'<span class="verify-code-value">{payload_hash[-8:]}</span>' in text
    )
    assert "Codice di verifica" in text
    assert '<label for="hash_suffix">Ricopia il codice di verifica</label>' in text
    assert "Ultimi 8 caratteri" not in text

    technical = text.split("<summary>Dettagli tecnici</summary>", 1)

    # Before the technical details the full hash is only in the hidden
    # field that detects a plan changed after being shown.
    visible = technical[0].replace(
        f'name="displayed_hash" value="{payload_hash}"',
        "",
    )

    assert len(technical) == 2
    assert "SHA-256 del piano" in technical[1]
    assert payload_hash[:-8] in technical[1]
    assert payload_hash[:-8] not in visible
    assert "Payload canonico" in technical[1]
