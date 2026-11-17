"""Read-only access to the JSONL audit files of one fixed directory.

No file name ever comes from a request. The directory is scanned, the
run IDs found inside the files are indexed, and a request can only pick
one of those run IDs: a path cannot be built from user input.

The index stays in memory and only files whose name, size or
modification time changed are read again. Each refresh reads at most
MAX_BYTES_READ_PER_REFRESH bytes, so the cost of a page does not grow
with the size of the directory; files left for later are reported.
The raw lines are not kept: they are read again only to download a run.
"""

import json
import os
import re
import stat
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from secure_ioc_agent.audit.console_audit import CONSOLE_RUN_ID_FILES

RUN_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_LOG_FILE_PATTERN = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.(?:jsonl|ndjson)$"
)
MAX_LOG_FILES = 500
MAX_LOG_FILE_BYTES = 8 * 1024 * 1024
MAX_BYTES_READ_PER_REFRESH = 32 * 1024 * 1024
MAX_INDEXED_BYTES = 256 * 1024 * 1024
EVENTS_PAGE_SIZE = 100
OUTCOME_CONFLICT = "ESITI DISCORDANTI"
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
        "SESSIONS_CLOSED_BY_LOCK",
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

FileReader = Callable[[Path], bytes]


class AuditFileError(OSError):
    """A file that is not a regular file within the size limit."""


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
    source_file: str
    # Position of the line in its file, counting from 1: the console runs
    # always write step 0, so the line is what tells their events apart.
    line_number: int = 0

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
    source_files: tuple[str, ...]

    @property
    def spans_several_files(self) -> bool:
        """Return whether the events of the run come from several files."""
        return len(self.source_files) > 1


@dataclass(frozen=True, slots=True)
class AuditIndex:
    """Events of every run found in the audit directory.

    skipped_files: files not read because too large, unreadable, beyond
    the file count or beyond the total indexed size.
    deferred_files: files not read yet because this refresh reached its
    byte budget; a later request reads them.
    misplaced_events: console events found outside the console's file,
    and misplaced_files the files that hold them.
    """

    runs: dict[str, tuple[AuditRecord, ...]]
    invalid_lines: int
    skipped_files: int
    deferred_files: int
    misplaced_events: int
    misplaced_files: tuple[str, ...]

    def source_files(self, run_id: str) -> tuple[str, ...]:
        """Return the files that hold events of one run, sorted."""
        return tuple(
            sorted({record.source_file for record in self.runs[run_id]})
        )

    def summary(self, run_id: str) -> RunSummary:
        """Return the summary of one indexed run."""
        return summarize_run(
            run_id,
            self.runs[run_id],
            self.source_files(run_id),
        )

    def summaries(self) -> list[RunSummary]:
        """Return one summary per run, most recent first."""
        summaries = [self.summary(run_id) for run_id in self.runs]
        oldest = datetime.min.replace(tzinfo=UTC)

        return sorted(
            summaries,
            key=lambda summary: (
                summary.started_at or oldest,
                summary.run_id,
            ),
            reverse=True,
        )


@dataclass(frozen=True, slots=True)
class _FileEntry:
    """Name, size and modification time of one candidate file."""

    name: str
    size: int
    modified_ns: int


@dataclass(frozen=True, slots=True)
class _ParsedFile:
    """Events of one file, valid while its size and mtime stay the same."""

    size: int
    modified_ns: int
    records: tuple[AuditRecord, ...]
    invalid_lines: int
    misplaced_events: int


def read_regular_file(path: Path) -> bytes:
    """Read a regular file of at most MAX_LOG_FILE_BYTES bytes.

    The checks are repeated here, right before reading: the file may
    have been replaced since the directory was scanned.
    """
    status = os.lstat(path)

    if not stat.S_ISREG(status.st_mode):
        raise AuditFileError("Not a regular file")

    with path.open("rb") as handle:
        content = handle.read(MAX_LOG_FILE_BYTES + 1)

    if len(content) > MAX_LOG_FILE_BYTES:
        raise AuditFileError("File larger than the limit")

    return content


def file_contains_run_id(path: Path, run_id: str) -> bool:
    """Return whether one audit file already holds events of a run.

    The file is read with the limits of the audit viewer. A missing
    file holds nothing; a file that cannot be read within the limits
    raises AuditFileError or OSError, so the caller cannot mistake an
    unchecked file for one without the run.
    """
    try:
        content = read_regular_file(path)
    except FileNotFoundError:
        return False

    for raw_line in content.splitlines():
        try:
            payload = json.loads(raw_line)
        except (ValueError, RecursionError):
            continue

        if isinstance(payload, dict) and payload.get("run_id") == run_id:
            return True

    return False


class AuditDirectoryReader:
    """Keep an index of one audit directory, refreshed incrementally.

    One instance serves a whole console; the lock keeps two requests
    from refreshing the index at the same time.
    """

    def __init__(
        self,
        directory: Path,
        read_file: FileReader = read_regular_file,
    ) -> None:
        self._directory = directory
        self._read_file = read_file
        self._files: dict[str, _ParsedFile] = {}
        self._lock = threading.Lock()

    def index(self) -> AuditIndex:
        """Return the index, reading only new or changed files."""
        with self._lock:
            return self._refresh()

    def run_lines(self, index: AuditIndex, run_id: str) -> bytes:
        """Read again the raw lines of one indexed run, for download.

        Only the files that hold the run are read, and only the lines
        that the index would accept for that run are returned.
        """
        lines: list[bytes] = []

        for name in index.source_files(run_id):
            try:
                content = self._read_file(self._directory / name)
            except OSError:
                continue

            for raw_line in content.splitlines():
                record = _parse_line(raw_line, name, 0)

                if (
                    record is not None
                    and record.run_id == run_id
                    and not _is_misplaced(record)
                ):
                    lines.append(raw_line + b"\n")

        return b"".join(lines)

    def _refresh(self) -> AuditIndex:
        entries, skipped_files = self._scan()
        # The most recently modified files are read first: they hold
        # the runs shown on the overview.
        entries.sort(key=lambda entry: (-entry.modified_ns, entry.name))
        skipped_files += max(0, len(entries) - MAX_LOG_FILES)

        files: dict[str, _ParsedFile] = {}
        read_budget = MAX_BYTES_READ_PER_REFRESH
        indexed_bytes = 0
        deferred_files = 0

        for entry in entries[:MAX_LOG_FILES]:
            if indexed_bytes + entry.size > MAX_INDEXED_BYTES:
                skipped_files += 1
                continue

            cached = self._files.get(entry.name)

            if (
                cached is not None
                and cached.size == entry.size
                and cached.modified_ns == entry.modified_ns
            ):
                files[entry.name] = cached
                indexed_bytes += entry.size
                continue

            if entry.size > read_budget:
                deferred_files += 1
                continue

            try:
                content = self._read_file(self._directory / entry.name)
            except OSError:
                skipped_files += 1
                continue

            read_budget -= len(content)
            indexed_bytes += entry.size
            files[entry.name] = _parse_file(entry, content)

        self._files = files
        return _build_index(files, skipped_files, deferred_files)

    def _scan(self) -> tuple[list[_FileEntry], int]:
        """List the regular files with a plain name and allowed size."""
        entries: list[_FileEntry] = []
        skipped_files = 0

        with os.scandir(self._directory) as scanned:
            for item in scanned:
                if not item.is_file(follow_symlinks=False):
                    continue

                if _LOG_FILE_PATTERN.fullmatch(item.name) is None:
                    continue

                status = item.stat(follow_symlinks=False)

                if status.st_size > MAX_LOG_FILE_BYTES:
                    skipped_files += 1
                    continue

                entries.append(
                    _FileEntry(
                        name=item.name,
                        size=status.st_size,
                        modified_ns=status.st_mtime_ns,
                    )
                )

        return entries, skipped_files


def _parse_file(entry: _FileEntry, content: bytes) -> _ParsedFile:
    """Parse the lines of one file, leaving out misplaced console events."""
    records: list[AuditRecord] = []
    invalid_lines = 0
    misplaced_events = 0

    for line_number, raw_line in enumerate(content.splitlines(), start=1):
        if not raw_line.strip():
            continue

        record = _parse_line(raw_line, entry.name, line_number)

        if record is None:
            invalid_lines += 1
        elif _is_misplaced(record):
            misplaced_events += 1
        else:
            records.append(record)

    return _ParsedFile(
        size=entry.size,
        modified_ns=entry.modified_ns,
        records=tuple(records),
        invalid_lines=invalid_lines,
        misplaced_events=misplaced_events,
    )


def _build_index(
    files: dict[str, _ParsedFile],
    skipped_files: int,
    deferred_files: int,
) -> AuditIndex:
    """Group the events of the parsed files by run, files by name."""
    runs: dict[str, list[AuditRecord]] = {}
    invalid_lines = 0
    misplaced_events = 0
    misplaced_files: list[str] = []

    for name in sorted(files):
        parsed = files[name]
        invalid_lines += parsed.invalid_lines
        misplaced_events += parsed.misplaced_events

        if parsed.misplaced_events:
            misplaced_files.append(name)

        for record in parsed.records:
            runs.setdefault(record.run_id, []).append(record)

    return AuditIndex(
        runs={run_id: tuple(records) for run_id, records in runs.items()},
        invalid_lines=invalid_lines,
        skipped_files=skipped_files,
        deferred_files=deferred_files,
        misplaced_events=misplaced_events,
        misplaced_files=tuple(misplaced_files),
    )


def _is_misplaced(record: AuditRecord) -> bool:
    """Return whether a console run ID comes from another file."""
    expected = CONSOLE_RUN_ID_FILES.get(record.run_id)
    return expected is not None and record.source_file != expected


def summarize_run(
    run_id: str,
    records: tuple[AuditRecord, ...],
    source_files: tuple[str, ...] = (),
) -> RunSummary:
    """Compute outcome and counters from the events of one run.

    The outcome is computed for each source file: when the files of a
    run disagree, no file wins by being read last and the outcome is
    OUTCOME_CONFLICT.
    """
    outcomes: dict[str, str] = {}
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
                outcomes[record.source_file] = reason
        elif record.event in {"RUN_COMPLETED", "RUN_FAILED", "RUN_CANCELLED"}:
            outcomes.setdefault(record.source_file, record.event)
            iterations = _as_int(record.details.get("iterations"))
            tool_calls = _as_int(record.details.get("tool_call_count"))
            total_tokens = record.total_tokens
        elif record.event == "MODEL_RESPONSE_REJECTED":
            rejected += 1

    if started_at is None and records:
        started_at = records[0].timestamp

    distinct_outcomes = set(outcomes.values())

    if not distinct_outcomes:
        outcome = "—"
    elif len(distinct_outcomes) == 1:
        outcome = distinct_outcomes.pop()
    else:
        outcome = OUTCOME_CONFLICT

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
        source_files=source_files,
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


def _parse_line(
    raw_line: bytes,
    source_file: str,
    line_number: int,
) -> AuditRecord | None:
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

    try:
        timestamp = _parse_timestamp(payload.get("timestamp"))
    except _UnrepresentableTimestampError:
        return None

    details = payload.get("details")
    success = payload.get("success")
    tool_name = payload.get("tool_name")
    error_type = payload.get("error_type")

    return AuditRecord(
        run_id=run_id,
        step=_as_int(payload.get("step")),
        event=event,
        timestamp=timestamp,
        success=success if isinstance(success, bool) else None,
        tool_name=tool_name if isinstance(tool_name, str) else None,
        error_type=error_type if isinstance(error_type, str) else None,
        total_tokens=_as_int(payload.get("total_tokens")),
        details=details if isinstance(details, dict) else {},
        source_file=source_file,
        line_number=line_number,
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

    try:
        return value.astimezone(UTC)
    except OverflowError as exc:
        # Year 1 or 9999 with an offset: the UTC value does not exist.
        raise _UnrepresentableTimestampError from exc


class _UnrepresentableTimestampError(ValueError):
    """A timestamp that cannot be converted to UTC: the line is invalid."""


def _as_int(raw_value: object) -> int | None:
    """Return a plain integer or None."""
    if isinstance(raw_value, int) and not isinstance(raw_value, bool):
        return raw_value

    return None
