"""Ready-to-copy agent command shown after an approval.

The command is text for the analyst's terminal: the console never runs
it. Two styles exist: ``powershell`` invokes run_agent on the host, one
argument per line; ``docker`` is a single ``docker compose run`` line for
the console-agent service, identical in PowerShell and in bash. Paths
come from the console's own start-up arguments, the identifiers from the
database; every value is either checked against a strict pattern or
quoted as a PowerShell literal.
"""

import re
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from secure_ioc_agent.audit.console_audit import RESERVED_RUN_IDS
from secure_ioc_agent.web.audit_reader import RUN_ID_PATTERN

AGENT_RUN_ID_PREFIX = "AGENT-"
AGENT_AUDIT_FILE_PREFIX = "agent-"
DOCKER_AGENT_SERVICE = "console-agent"

# Characters that PowerShell treats as the delimiter of a single-quoted
# string: the ASCII apostrophe and its typographic variants.
_POWERSHELL_SINGLE_QUOTES = "'‘’‚‛"
_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")
# Docker style: the path is printed unquoted, so only an absolute POSIX
# path made of characters that no shell treats specially is accepted.
_POSIX_SAFE_PATH_PATTERN = re.compile(r"^/[A-Za-z0-9_./-]{1,250}$")


class AgentCommandStyle(StrEnum):
    """Terminal for which the agent command is written."""

    POWERSHELL = "powershell"
    DOCKER = "docker"


@dataclass(frozen=True, slots=True)
class AgentCommand:
    """The command lines and the values chosen for the analyst."""

    run_id: str
    audit_log: str
    lines: tuple[str, ...]
    style: AgentCommandStyle = AgentCommandStyle.POWERSHELL

    @property
    def text(self) -> str:
        """Return the command as it is shown, one line per argument."""
        return "\n".join(self.lines)


def powershell_literal(value: str) -> str:
    """Quote one value as a PowerShell single-quoted literal.

    Inside single quotes PowerShell expands nothing ($, backtick): only
    the quote characters must be doubled.
    """
    escaped = "".join(
        character * 2 if character in _POWERSHELL_SINGLE_QUOTES else character
        for character in value
    )

    return f"'{escaped}'"


def build_agent_command(
    database: str,
    log_directory: str,
    plan_id: str,
    approval_id: str,
    payload_hash: str,
    decided_at: datetime,
    style: AgentCommandStyle = AgentCommandStyle.POWERSHELL,
) -> AgentCommand | None:
    """Return the run_agent command that applies one approved plan.

    The time of the decision makes run ID and audit file distinct for
    each approval, and stable when the page is loaded again. None means
    that a stored identifier, or in the Docker style the log folder,
    does not have the expected format: no command is better than a
    command built from unexpected text.
    """
    if (
        _IDENTIFIER_PATTERN.fullmatch(plan_id) is None
        or _IDENTIFIER_PATTERN.fullmatch(approval_id) is None
        or _HASH_PATTERN.fullmatch(payload_hash) is None
    ):
        return None

    suffix = f"{plan_id}-{decided_at:%H%M%S}"
    run_id = AGENT_RUN_ID_PREFIX + suffix
    reserved = {item.casefold() for item in RESERVED_RUN_IDS}

    if (
        RUN_ID_PATTERN.fullmatch(run_id) is None
        or run_id.casefold() in reserved
    ):
        return None

    file_name = f"{AGENT_AUDIT_FILE_PREFIX}{suffix}.jsonl"
    request = (
        f"Applica il piano {plan_id} con l'approval {approval_id} "
        f"e hash {payload_hash}"
    )

    if style is AgentCommandStyle.DOCKER:
        docker_audit_log = _join_posix_path(log_directory, file_name)

        if docker_audit_log is None:
            return None

        return AgentCommand(
            run_id=run_id,
            audit_log=docker_audit_log,
            lines=(
                (
                    f"docker compose run --rm {DOCKER_AGENT_SERVICE} "
                    f"--audit-log {docker_audit_log} "
                    f"--run-id {run_id} "
                    f'--request "{request}"'
                ),
            ),
            style=style,
        )

    audit_log = _join_log_path(log_directory, file_name)

    return AgentCommand(
        run_id=run_id,
        audit_log=audit_log,
        lines=(
            "python -m secure_ioc_agent.cli.run_agent `",
            f"  --database {powershell_literal(database.strip())} `",
            f"  --audit-log {powershell_literal(audit_log)} `",
            f"  --run-id {run_id} `",
            f'  --request "{request}"',
        ),
        style=style,
    )


def _join_log_path(log_directory: str, file_name: str) -> str:
    """Join folder and file name with the separator that the folder uses.

    A folder written only with forward slashes (a path inside a Linux
    container) keeps them; any other folder, a bare name included, is
    joined with a backslash as on Windows.
    """
    directory = log_directory.strip()
    separator = "/" if "/" in directory and "\\" not in directory else "\\"
    trimmed = directory.rstrip("\\/")

    if not trimmed:
        return f"/{file_name}" if directory.startswith("/") else f".\\{file_name}"

    return f"{trimmed}{separator}{file_name}"


def _join_posix_path(log_directory: str, file_name: str) -> str | None:
    """Return the POSIX audit path, or None if it is not safe unquoted."""
    audit_log = f"{log_directory.strip().rstrip('/')}/{file_name}"

    if (
        _POSIX_SAFE_PATH_PATTERN.fullmatch(audit_log) is None
        or "/../" in audit_log
        or "//" in audit_log
    ):
        return None

    return audit_log
