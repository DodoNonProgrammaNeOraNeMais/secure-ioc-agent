"""Server-side limits on text received from MCP clients.

The JSON schemas shown to the model are advisory: these checks are the
ones that actually bound identifiers, reasons and decision lists, and that
keep control or bidirectional characters out of stored data and of the
text later shown to analysts, operators and the model.
"""

import re
from collections.abc import Sized

from mcp.server.mcpserver.exceptions import ToolError

NEW_IDENTIFIER_PATTERN = re.compile(r"^[A-Z0-9][A-Z0-9-]{0,19}$")
MAX_LOOKUP_LENGTH = 64
MAX_REASON_LENGTH = 500
MAX_DECISIONS = 128


def require_lookup_text(
    raw_value: str,
    field_name: str,
) -> str:
    """Return a stripped, printable, bounded identifier used for lookups."""
    value = raw_value.strip()

    if not value:
        raise ToolError(
            f"{field_name} must be a non-blank string"
        )

    if len(value) > MAX_LOOKUP_LENGTH or not value.isprintable():
        raise ToolError(
            f"{field_name} must be printable text of at most "
            f"{MAX_LOOKUP_LENGTH} characters"
        )

    return value


def require_new_identifier(
    raw_value: str,
    field_name: str,
) -> str:
    """Return an identifier for a new record in the project format."""
    value = raw_value.strip()

    if NEW_IDENTIFIER_PATTERN.fullmatch(value) is None:
        raise ToolError(
            f"{field_name} must use uppercase letters, digits and "
            "hyphens, at most 20 characters"
        )

    return value


def normalize_reason(
    raw_value: str | None,
) -> str | None:
    """Normalize an optional reason and reject unsafe or oversized text."""
    if raw_value is None:
        return None

    value = raw_value.strip()

    if not value:
        return None

    if len(value) > MAX_REASON_LENGTH or not value.isprintable():
        raise ToolError(
            "reason must be printable text of at most "
            f"{MAX_REASON_LENGTH} characters"
        )

    return value


def require_decision_count(
    decisions: Sized,
) -> None:
    """Reject empty or oversized decision lists."""
    if not len(decisions):
        raise ToolError(
            "decisions must contain at least one item"
        )

    if len(decisions) > MAX_DECISIONS:
        raise ToolError(
            f"decisions must contain at most {MAX_DECISIONS} items"
        )
