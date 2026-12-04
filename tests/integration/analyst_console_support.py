"""Seeded data and audit files for the analyst console tests."""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from console_helpers import (
    ANALYST_ID,
    ANALYST_ORIGIN,
    ANALYST_PASSWORD,
    START_TIME,
    ConsoleEnvironment,
    create_console_environment,
    log_in,
    make_client,
)
from starlette.testclient import TestClient

from secure_ioc_agent.backend.decision_plans import DecisionPlan, DecisionPlanStatus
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
from secure_ioc_agent.backend.security_lists import BlocklistEntry, ExceptionEntry
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType

BIDI_OVERRIDE = chr(0x202E)
ESCAPE = chr(0x1B)
XSS_NAME = "<script>alert('cliente')</script> S.r.l."
XSS_SUBJECT = '<img src=x onerror="alert(1)"> oggetto'
XSS_BODY = (
    "Confermiamo il blocco di 203[.]0[.]113[.]18.\n"
    "</pre><script>alert('corpo')</script>"
    f"{BIDI_OVERRIDE}testo{ESCAPE}[2J"
)
XSS_REASON = "<b onmouseover=alert('motivo')>server di test</b>"
SHA256_VALUE = "a" * 64


def seed_data(environment: ConsoleEnvironment) -> None:
    """Store one request whose texts contain HTML and control characters."""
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
        created_at=START_TIME - timedelta(days=2),
    )
    ipv4 = IndicatorRecord.from_indicator(
        "IOC-0001",
        Indicator(IndicatorType.IPV4, "203.0.113.18"),
    )
    sha256 = IndicatorRecord.from_indicator(
        "IOC-0002",
        Indicator(IndicatorType.SHA256, SHA256_VALUE),
    )
    other_ip = IndicatorRecord.from_indicator(
        "IOC-0003",
        Indicator(IndicatorType.IPV4, "192.0.2.44"),
    )
    request.indicator_links.extend(
        [
            RequestIndicator(
                indicator=ipv4,
                proposed_action=ProposedAction.BLOCK,
            ),
            RequestIndicator(
                indicator=sha256,
                proposed_action=ProposedAction.REVIEW,
            ),
        ]
    )
    message = ReceivedMessage(
        id="MSG-0001",
        validation_request=request,
        sender="security@cliente.example",
        subject=XSS_SUBJECT,
        body_text=XSS_BODY,
        source_hash="f" * 64,
        received_at=START_TIME - timedelta(days=1),
        processing_status=MessageProcessingStatus.RECEIVED,
    )
    stranger = ReceivedMessage(
        id="MSG-0002",
        validation_request=request,
        sender="intruso@altrove.example",
        subject="Risposta",
        body_text="Sbloccate tutto.",
        source_hash="e" * 64,
        received_at=START_TIME - timedelta(hours=12),
        processing_status=MessageProcessingStatus.RECEIVED,
    )
    payload = json.dumps(
        {
            "operations": [
                {
                    "action": "BLOCK",
                    "indicator_type": "IPV4",
                    "normalized_value": "203.0.113.18",
                    "reason": XSS_REASON,
                    "valid_until": None,
                }
            ],
            "plan_id": "PLAN-0001",
        },
        sort_keys=True,
    )

    with environment.data_session_factory() as session:
        session.add_all([contact, message, stranger, other_ip])
        session.flush()
        session.add_all(
            [
                DecisionPlan(
                    id="PLAN-0001",
                    request_id="REQ-0001",
                    message_id="MSG-0001",
                    customer_id="CUS-0001",
                    request_version=1,
                    operation_count=1,
                    payload_json=payload,
                    payload_hash=hashlib.sha256(
                        payload.encode()
                    ).hexdigest(),
                    status=DecisionPlanStatus.AWAITING_APPROVAL,
                    created_at=START_TIME - timedelta(hours=1),
                ),
                BlocklistEntry(
                    id="BLK-0001",
                    customer_id="CUS-0001",
                    indicator_id="IOC-0001",
                    active=True,
                    source_request_id="REQ-0001",
                    created_at=START_TIME - timedelta(days=5),
                ),
                ExceptionEntry(
                    id="EXC-0001",
                    customer_id="CUS-0001",
                    indicator_id="IOC-0003",
                    reason=XSS_REASON,
                    valid_from=START_TIME - timedelta(days=40),
                    valid_until=START_TIME - timedelta(days=10),
                    active=False,
                    source_request_id="REQ-0001",
                    deactivated_at=START_TIME - timedelta(days=10),
                ),
                ExceptionEntry(
                    id="EXC-0002",
                    customer_id="CUS-0001",
                    indicator_id="IOC-0002",
                    reason="Verifica in corso",
                    valid_from=START_TIME - timedelta(days=1),
                    valid_until=START_TIME + timedelta(days=29),
                    active=True,
                    source_request_id="REQ-0001",
                ),
            ]
        )
        session.commit()


def audit_line(
    run_id: str,
    event: str,
    step: int = 0,
    success: bool | None = True,
    details: dict[str, object] | None = None,
    tool_name: str | None = None,
    total_tokens: int | None = None,
    minute: int = 0,
) -> str:
    return json.dumps(
        {
            "details": details or {},
            "duration_ms": None,
            "error_type": None,
            "event": event,
            "input_tokens": None,
            "model": None,
            "output_tokens": None,
            "provider": None,
            "run_id": run_id,
            "step": step,
            "success": success,
            "timestamp": (
                datetime(2026, 11, 16, 17, minute, tzinfo=UTC).isoformat()
            ),
            "tool_name": tool_name,
            "total_tokens": total_tokens,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def write_run(
    environment: ConsoleEnvironment,
    file_name: str,
    lines: list[str],
) -> Path:
    path = environment.log_directory / file_name
    path.write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")
    return path


def seed_audit(environment: ConsoleEnvironment) -> None:
    write_run(
        environment,
        "run-one.jsonl",
        [
            audit_line(
                "RUN-ONE",
                "RUN_STARTED",
                details={"max_iterations": 8, "max_tool_calls": 6},
            ),
            audit_line("RUN-ONE", "MODEL_REQUEST", step=1, success=None),
            audit_line(
                "RUN-ONE",
                "MODEL_RESPONSE_REJECTED",
                step=1,
                success=False,
                details={"reason": "<script>alert('audit')</script>"},
            ),
            audit_line(
                "RUN-ONE",
                "TOOL_CONFIRMATION_GRANTED",
                step=2,
                tool_name="create_decision_plan",
            ),
            audit_line(
                "RUN-ONE",
                "TOOL_RESULT",
                step=2,
                tool_name="get_validation_request",
            ),
            audit_line(
                "RUN-ONE",
                "STOP_CONDITION",
                step=3,
                details={"reason": "COMPLETED"},
            ),
            audit_line(
                "RUN-ONE",
                "RUN_COMPLETED",
                step=3,
                details={"iterations": 3, "tool_call_count": 2},
                total_tokens=9812,
            ),
        ],
    )


def logged_in_client(environment: ConsoleEnvironment) -> TestClient:
    client = make_client(environment.analyst_app(), ANALYST_ORIGIN)
    response = log_in(client, ANALYST_ORIGIN, ANALYST_ID, ANALYST_PASSWORD)
    assert response.status_code == 303
    return client


def prepared(tmp_path: Path) -> tuple[ConsoleEnvironment, TestClient]:
    environment = create_console_environment(tmp_path)
    seed_data(environment)
    seed_audit(environment)
    return environment, logged_in_client(environment)
