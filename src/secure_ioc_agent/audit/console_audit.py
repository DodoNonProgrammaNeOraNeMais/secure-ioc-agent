"""Audit events written by the web consoles and by the approval CLI."""

import threading
from pathlib import Path

from secure_ioc_agent.audit.jsonl_logger import JsonlAuditLogger
from secure_ioc_agent.audit.models import (
    AuditEvent,
    AuditEventType,
    JsonValue,
)
from secure_ioc_agent.backend.approval_service import PlanApprovalDetails
from secure_ioc_agent.mcp_server.clock import Clock, read_clock, system_clock

ANALYST_CONSOLE_RUN_ID = "CONSOLE-ANALYST"
OPERATOR_CONSOLE_RUN_ID = "CONSOLE-OPERATOR"
# Demonstration tool outside the system (see secure_ioc_agent.demo).
SIMULATOR_CONSOLE_RUN_ID = "CONSOLE-SIMULATOR"
APPROVAL_CLI_RUN_ID = "CLI-APPROVE-PLAN"

ANALYST_CONSOLE_AUDIT_FILE = "console-analyst.jsonl"
OPERATOR_CONSOLE_AUDIT_FILE = "console-operator.jsonl"
SIMULATOR_CONSOLE_AUDIT_FILE = "console-simulator.jsonl"

# Each console writes its run ID only into its own file. An event with
# one of these run IDs found in another file was not written by the
# console, and the audit viewer leaves it out of the timeline.
CONSOLE_RUN_ID_FILES: dict[str, str] = {
    ANALYST_CONSOLE_RUN_ID: ANALYST_CONSOLE_AUDIT_FILE,
    OPERATOR_CONSOLE_RUN_ID: OPERATOR_CONSOLE_AUDIT_FILE,
    SIMULATOR_CONSOLE_RUN_ID: SIMULATOR_CONSOLE_AUDIT_FILE,
}

# Run IDs that only the consoles and the approval CLI may write: an
# agent run must never use them.
RESERVED_RUN_IDS = frozenset(
    {
        ANALYST_CONSOLE_RUN_ID,
        OPERATOR_CONSOLE_RUN_ID,
        SIMULATOR_CONSOLE_RUN_ID,
        APPROVAL_CLI_RUN_ID,
    }
)

CHANNEL_CONSOLE = "CONSOLE"
CHANNEL_CLI = "CLI"


class ConsoleAuditLog:
    """Append console events to one JSONL file, one writer at a time.

    Detail keys must not contain words such as "password" or "token":
    the JSONL logger would redact their values, and those values must
    not be passed here in the first place.
    """

    def __init__(
        self,
        log_path: str | Path,
        run_id: str,
        clock: Clock = system_clock,
    ) -> None:
        self._logger = JsonlAuditLogger(log_path)
        self._run_id = run_id
        self._clock = clock
        self._lock = threading.Lock()

    @property
    def log_path(self) -> Path:
        """Return the validated audit-log path."""
        return self._logger.log_path

    def record(
        self,
        event_type: AuditEventType,
        success: bool | None,
        details: dict[str, JsonValue],
    ) -> None:
        """Write one event; raises AuditLoggingError when not recorded."""
        event = AuditEvent(
            run_id=self._run_id,
            step=0,
            event_type=event_type,
            timestamp=read_clock(self._clock),
            success=success,
            details=details,
        )

        with self._lock:
            self._logger.write(event)


def record_plan_decision(
    audit_log: ConsoleAuditLog,
    approval: PlanApprovalDetails,
    channel: str,
) -> None:
    """Write the audit event of one operator decision on a plan.

    The same event is written by the approval CLI and by the operator
    console. It must be called before the database commit: when it
    raises, the caller rolls the decision back.
    """
    audit_log.record(
        AuditEventType.PLAN_DECISION_RECORDED,
        success=True,
        details={
            "channel": channel,
            "operator_id": approval.operator_id,
            "plan_id": approval.plan_id,
            "approval_id": approval.approval_id,
            "payload_hash": approval.payload_hash,
            "decision": approval.status.value,
            "decided_at": approval.created_at.isoformat(),
            "expires_at": approval.expires_at.isoformat(),
        },
    )
