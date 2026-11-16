"""Read-only access to the JSONL audit files of one fixed directory.

No file name ever comes from a request. The directory is scanned, the
run IDs found inside the files are indexed, and a request can only pick
one of those run IDs: a path cannot be built from user input.
"""

import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

RUN_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_LOG_FILE_PATTERN = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.(?:jsonl|ndjson)$"
)
MAX_LOG_FILES = 500
MAX_LOG_FILE_BYTES = 8 * 1024 * 1024
EVENTS_PAGE_SIZE = 100
MAX_SUMMARY_LENGTH = 300

WRITE_TOOL_NAMES = frozenset(
    {"create_decision_plan", "apply_approved_decision_plan"}
)
_PROBLEM_EVENTS = frozenset(
    {
        "RUN_FAILED",
        "RUN_CANCELLED",
        "MODEL_ERROR",
        "MODEL_RESPONSE_REJECTED",
        "TOOL_ERROR",
        "TOOL_CONFIRMATION_DENIED",
        "LOGIN_FAILED",
        "ACCOUNT_LOCKED",
        "SESSION_EXPIRED",
    }
)
_WRITE_EVENTS = frozenset(
    {
        "TOOL_CONFIRMATION_REQUESTED",
        "TOOL_CONFIRMATION_GRANTED",
        "TOOL_CONFIRMATION_DENIED",
        "PLAN_DECISION_RECORDED",
    }
)

FILTER_ALL = "tutti"
FILTER_PROBLEMS = "errori"
FILTER_WRITES = "scritture"
EVENT_FILTERS: dict[str, str] = {
    FILTER_ALL: "Tutti",
    FILTER_PROBLEMS: "Solo errori e rifiuti",
    FILTER_WRITES: "Solo scritture",
}


@dataclass(frozen=True, slots=True)
class AuditRecord:
    """One event read from a JSONL file."""

    run_id: str
    step: int | None
    event: str
    timestamp: datetime | None
    success: bool | None
    tool_name: str | None
    error_type: str | None
    total_tokens: int | None
    details: dict[str, object]
    raw_line: bytes

    @property
    def is_problem(self) -> bool:
        """Return whether the event is an error or a refusal."""
        return self.success is False or self.event in _PROBLEM_EVENTS

    @property
    def is_write(self) -> bool:
        """Return whether the event concerns a writing operation."""
        return (
            self.event in _WRITE_EVENTS
            or self.tool_name in WRITE_TOOL_NAMES
        )

    @property
    def summary(self) -> str:
        """Return a short one-line description of the event."""
        parts: list[str] = []

        if self.tool_name:
            parts.append(self.tool_name)

        if self.error_type:
            parts.append(self.error_type)

        if self.details:
            parts.append(
                json.dumps(
                    self.details,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(", ", "="),
                )
            )

        if self.total_tokens is not None:
            parts.append(f"{self.total_tokens} token")

        text = " · ".join(parts)

        if len(text) > MAX_SUMMARY_LENGTH:
            return text[:MAX_SUMMARY_LENGTH] + "…"

        return text


@dataclass(frozen=True, slots=True)
class RunSummary:
    """Outcome and counters of one run."""

    run_id: str
    outcome: str
    iterations: int | None
    tool_calls: int | None
    total_tokens: int | None
    rejected_responses: int
    max_iterations: int | None
    max_tool_calls: int | None
    max_total_tokens: int | None
    started_at: datetime | None
    event_count: int


@dataclass(frozen=True, slots=True)
class AuditIndex:
    """Events of every run found in the audit directory."""

    runs: dict[str, tuple[AuditRecord, ...]]
    invalid_lines: int
    skipped_files: int

    def summaries(self) -> list[RunSummary]:
        """Return one summary per run, most recent first."""
        summaries = [
            summarize_run(run_id, records)
            for run_id, records in self.runs.items()
        ]
        oldest = datetime.min.replace(tzinfo=UTC)

        return sorted(
            summaries,
            key=lambda summary: (
                summary.started_at or oldest,
                summary.run_id,
            ),
            reverse=True,
        )


def read_audit_directory(directory: Path) -> AuditIndex:
    """Index the JSONL files that sit directly in the audit directory.

    Only regular files with a plain name are read: no subdirectory, no
    symbolic link, no file above the size limit.
    """
    runs: dict[str, list[AuditRecord]] = {}
    invalid_lines = 0
    skipped_files = 0
    names: list[str] = []

    with os.scandir(directory) as entries:
        for entry in entries:
            if not entry.is_file(follow_symlinks=False):
                continue

            if _LOG_FILE_PATTERN.fullmatch(entry.name) is None:
                continue

            if entry.stat(follow_symlinks=False).st_size > MAX_LOG_FILE_BYTES:
                skipped_files += 1
                continue

            names.append(entry.name)

    names.sort()
    skipped_files += max(0, len(names) - MAX_LOG_FILES)

    for name in names[:MAX_LOG_FILES]:
        try:
            content = (directory / name).read_bytes()
        except OSError:
            skipped_files += 1
            continue

        for raw_line in content.splitlines():
            if not raw_line.strip():
                continue

            record = _parse_line(raw_line)

            if record is None:
                invalid_lines += 1
                continue

            runs.setdefault(record.run_id, []).append(record)

    return AuditIndex(
        runs={
            run_id: tuple(records)
            for run_id, records in runs.items()
        },
        invalid_lines=invalid_lines,
        skipped_files=skipped_files,
    )


def summarize_run(
    run_id: str,
    records: tuple[AuditRecord, ...],
) -> RunSummary:
    """Compute outcome and counters from the events of one run."""
    outcome = "—"
    iterations: int | None = None
    tool_calls: int | None = None
    total_tokens: int | None = None
    limits: dict[str, object] = {}
    started_at: datetime | None = None
    rejected = 0

    for record in records:
        if record.event == "RUN_STARTED":
            limits = record.details
            started_at = record.timestamp
        elif record.event == "STOP_CONDITION":
            reason = record.details.get("reason")
            if isinstance(reason, str):
                outcome = reason
        elif record.event in {"RUN_COMPLETED", "RUN_FAILED", "RUN_CANCELLED"}:
            if outcome == "—":
                outcome = record.event
            iterations = _as_int(record.details.get("iterations"))
            tool_calls = _as_int(record.details.get("tool_call_count"))
            total_tokens = record.total_tokens
        elif record.event == "MODEL_RESPONSE_REJECTED":
            rejected += 1

    if started_at is None and records:
        started_at = records[0].timestamp

    return RunSummary(
        run_id=run_id,
        outcome=outcome,
        iterations=iterations,
        tool_calls=tool_calls,
        total_tokens=total_tokens,
        rejected_responses=rejected,
        max_iterations=_as_int(limits.get("max_iterations")),
        max_tool_calls=_as_int(limits.get("max_tool_calls")),
        max_total_tokens=_as_int(limits.get("max_total_tokens")),
        started_at=started_at,
        event_count=len(records),
    )


def filter_records(
    records: tuple[AuditRecord, ...],
    event_filter: str,
) -> tuple[AuditRecord, ...]:
    """Apply one of the supported event filters."""
    if event_filter == FILTER_PROBLEMS:
        return tuple(record for record in records if record.is_problem)

    if event_filter == FILTER_WRITES:
        return tuple(record for record in records if record.is_write)

    return records


def _parse_line(raw_line: bytes) -> AuditRecord | None:
    """Parse one JSONL line; return None when it is not a valid event."""
    try:
        payload = json.loads(raw_line)
    except (ValueError, RecursionError):
        return None

    if not isinstance(payload, dict):
        return None

    run_id = payload.get("run_id")
    event = payload.get("event")

    if (
        not isinstance(run_id, str)
        or RUN_ID_PATTERN.fullmatch(run_id) is None
        or not isinstance(event, str)
    ):
        return None

    details = payload.get("details")
    success = payload.get("success")
    tool_name = payload.get("tool_name")
    error_type = payload.get("error_type")

    return AuditRecord(
        run_id=run_id,
        step=_as_int(payload.get("step")),
        event=event,
        timestamp=_parse_timestamp(payload.get("timestamp")),
        success=success if isinstance(success, bool) else None,
        tool_name=tool_name if isinstance(tool_name, str) else None,
        error_type=error_type if isinstance(error_type, str) else None,
        total_tokens=_as_int(payload.get("total_tokens")),
        details=details if isinstance(details, dict) else {},
        raw_line=raw_line,
    )


def _parse_timestamp(raw_value: object) -> datetime | None:
    """Parse an ISO timestamp written by the audit logger."""
    if not isinstance(raw_value, str):
        return None

    try:
        value = datetime.fromisoformat(raw_value)
    except ValueError:
        return None

    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)

    return value.astimezone(UTC)


def _as_int(raw_value: object) -> int | None:
    """Return a plain integer or None."""
    if isinstance(raw_value, int) and not isinstance(raw_value, bool):
        return raw_value

    return None
