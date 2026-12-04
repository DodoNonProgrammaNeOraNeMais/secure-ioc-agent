"""Seeded plans and request helpers for the operator console tests."""

import re
from datetime import timedelta
from pathlib import Path

import httpx2
from console_helpers import (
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
from starlette.testclient import TestClient

from secure_ioc_agent.backend.decision_plan_service import create_decision_plan
from secure_ioc_agent.backend.decision_plans import DecisionPlan
from secure_ioc_agent.backend.decision_validation import (
    CustomerDecisionAction,
    CustomerIndicatorDecision,
    validate_indicator_decisions,
)
from secure_ioc_agent.backend.models import (
    Customer,
    CustomerContact,
    CustomerStatus,
    IndicatorRecord,
    MessageProcessingStatus,
    ProposedAction,
    ReceivedMessage,
    RequestIndicator,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.backend.operator_accounts import ConsoleKind
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType

XSS_NAME = "<script>alert('cliente')</script> S.r.l."
XSS_REASON = "<img src=x onerror=alert('motivo')>"
SHA256_VALUE = "a" * 64
PLAN_ID = "PLAN-0001"
_HASH_PATTERN = re.compile(r'name="displayed_hash" value="([0-9a-f]{64})"')


def seed_plan(
    environment: ConsoleEnvironment,
    with_exception: bool = True,
) -> str:
    """Create one real plan awaiting approval and return its hash."""
    customer = Customer(
        id="CUS-0001",
        name=XSS_NAME,
        status=CustomerStatus.ACTIVE,
    )
    contact = CustomerContact(
        id="CON-0001",
        customer=customer,
        display_email="security@cliente.example",
        normalized_email="security@cliente.example",
        is_authorized=True,
        valid_from=START_TIME - timedelta(days=30),
    )
    request = ValidationRequest(
        id="REQ-0001",
        customer=customer,
        status=ValidationRequestStatus.AWAITING_RESPONSE,
    )
    ipv4 = Indicator(IndicatorType.IPV4, "203.0.113.18")
    sha256 = Indicator(IndicatorType.SHA256, SHA256_VALUE)
    request.indicator_links.extend(
        [
            RequestIndicator(
                indicator=IndicatorRecord.from_indicator("IOC-0001", ipv4),
                proposed_action=ProposedAction.BLOCK,
            ),
            RequestIndicator(
                indicator=IndicatorRecord.from_indicator("IOC-0002", sha256),
                proposed_action=ProposedAction.REVIEW,
            ),
        ]
    )
    message = ReceivedMessage(
        id="MSG-0001",
        validation_request=request,
        sender="security@cliente.example",
        subject="Risposta alla richiesta REQ-0001",
        # The hostile text sits next to the hash: it reaches the page only
        # inside the server's quotation, escaped like any stored text.
        body_text=(
            "Bloccare 203.0.113.18.\n\n"
            f"Eccezione per {SHA256_VALUE}: {XSS_REASON}."
        ),
        source_hash="f" * 64,
        received_at=START_TIME - timedelta(hours=2),
        processing_status=MessageProcessingStatus.RECEIVED,
    )
    decisions = [
        CustomerIndicatorDecision(
            indicator=ipv4,
            action=CustomerDecisionAction.BLOCK,
        )
    ]

    if with_exception:
        decisions.append(
            CustomerIndicatorDecision(
                indicator=sha256,
                action=CustomerDecisionAction.EXCEPTION,
            )
        )

    created_at = START_TIME - timedelta(hours=1)

    with environment.data_session_factory() as session:
        session.add_all([contact, message])
        session.commit()

        validation_result = validate_indicator_decisions(
            session=session,
            message_id="MSG-0001",
            request_id="REQ-0001",
            decisions=decisions,
            at_time=created_at,
        )
        create_decision_plan(
            session=session,
            plan_id=PLAN_ID,
            message_id="MSG-0001",
            validation_result=validation_result,
            created_at=created_at,
        )
        session.commit()

        plan = session.get(DecisionPlan, PLAN_ID)
        assert plan is not None
        return plan.payload_hash


def operator_client(environment: ConsoleEnvironment) -> TestClient:
    client = make_client(environment.operator_app(), OPERATOR_ORIGIN)
    response = log_in(
        client,
        OPERATOR_ORIGIN,
        OPERATOR_ID,
        OPERATOR_PASSWORD,
    )
    assert response.status_code == 303
    return client


def prepared(
    tmp_path: Path,
) -> tuple[ConsoleEnvironment, TestClient, str]:
    environment = create_console_environment(tmp_path)
    payload_hash = seed_plan(environment)
    return environment, operator_client(environment), payload_hash


def decision_form(
    client: TestClient,
    decision: str = "APPROVA",
    password: str = OPERATOR_PASSWORD,
    verified: bool = True,
) -> dict[str, str]:
    """Load the plan page and fill the form as the operator would."""
    page = client.get(f"/plans/{PLAN_ID}")
    assert page.status_code == 200
    match = _HASH_PATTERN.search(page.text)
    assert match is not None
    form = {
        "csrf_token": csrf_from(page),
        "displayed_hash": match.group(1),
        "hash_suffix": match.group(1)[-8:],
        "password": password,
        "decision": decision,
    }

    if verified:
        form["verified"] = "on"

    return form


def submit(
    client: TestClient,
    form: dict[str, str],
) -> httpx2.Response:
    return post_form(
        client,
        f"/plans/{PLAN_ID}/decision",
        form,
        OPERATOR_ORIGIN,
    )


def rejection_reasons(environment: ConsoleEnvironment) -> list[object]:
    reasons: list[object] = []

    for event in environment.audit_events(ConsoleKind.OPERATOR):
        details = event["details"]

        if event["event"] == "PLAN_DECISION_REJECTED" and isinstance(
            details, dict
        ):
            reasons.append(details["reason"])

    return reasons
