"""Audit events written by the web consoles and by the approval CLI."""

import threading
from pathlib import Path

from secure_ioc_agent.audit.jsonl_logger import JsonlAuditLogger
from secure_ioc_agent.audit.models import (
    AuditEvent,
    AuditEventType,
    JsonValue,
)
from secure_ioc_agent.mcp_server.clock import Clock, read_clock, system_clock

ANALYST_CONSOLE_RUN_ID = "CONSOLE-ANALYST"
OPERATOR_CONSOLE_RUN_ID = "CONSOLE-OPERATOR"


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
