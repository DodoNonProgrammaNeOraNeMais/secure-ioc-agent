"""Server-generated sequential identifiers such as REQ-0007 or MSG-0012."""

import re

from sqlalchemy import select
from sqlalchemy.orm import InstrumentedAttribute, Session

_PREFIX_PATTERN = re.compile(r"^[A-Z]{2,6}$")
_MAX_IDENTIFIER_LENGTH = 20


def next_sequential_identifier(
    session: Session,
    column: InstrumentedAttribute[str],
    prefix: str,
) -> str:
    """Return PREFIX-NNNN, one more than the highest number in use.

    Identifiers with the same prefix but another shape (for example
    written by hand in a test) are ignored. Two concurrent writers may
    compute the same value: the primary key refuses the second one and
    its transaction is rolled back.
    """
    if _PREFIX_PATTERN.fullmatch(prefix) is None:
        raise ValueError("Identifier prefix must be 2-6 uppercase letters")

    pattern = re.compile(rf"^{prefix}-(\d{{4,10}})$")
    highest = 0

    for value in session.scalars(
        select(column).where(column.startswith(f"{prefix}-"))
    ):
        match = pattern.fullmatch(value)

        if match is not None:
            highest = max(highest, int(match.group(1)))

    identifier = f"{prefix}-{highest + 1:04d}"

    if len(identifier) > _MAX_IDENTIFIER_LENGTH:
        raise ValueError(f"No identifier left for prefix {prefix}")

    return identifier
