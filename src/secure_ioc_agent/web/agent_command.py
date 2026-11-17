"""Ready-to-copy agent command shown after an approval.

The command is text for the analyst's PowerShell terminal: the console
never runs it. Paths come from the console's own start-up arguments,
the identifiers from the database; every value is either checked
against a strict pattern or quoted as a PowerShell literal.
"""

import re
from dataclasses import dataclass
from datetime import datetime

from secure_ioc_agent.audit.console_audit import RESERVED_RUN_IDS
from secure_ioc_agent.web.audit_reader import RUN_ID_PATTERN

AGENT_RUN_ID_PREFIX = "AGENT-"
AGENT_AUDIT_FILE_PREFIX = "agent-"

# Characters that PowerShell treats as the delimiter of a single-quoted
# string: the ASCII apostrophe and its typographic variants.
_POWERSHELL_SINGLE_QUOTES = "'‘’‚‛"
_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class AgentCommand:
    """The command lines and the values chosen for the analyst."""

    run_id: str
    audit_log: str
    lines: tuple[str, ...]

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
) -> AgentCommand | None:
    """Return the run_agent command that applies one approved plan.

    The time of the decision makes run ID and audit file distinct for
    each approval, and stable when the page is loaded again. None means
    that a stored identifier does not have the expected format: no
    command is better than a command built from unexpected text.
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

    directory = log_directory.strip().rstrip("\\/") or "."
    audit_log = f"{directory}\\{AGENT_AUDIT_FILE_PREFIX}{suffix}.jsonl"
    request = (
        f"Applica il piano {plan_id} con l'approval {approval_id} "
        f"e hash {payload_hash}"
    )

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
    )
