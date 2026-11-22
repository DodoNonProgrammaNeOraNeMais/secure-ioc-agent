"""Allowed status transitions of a validation request.

A request is CREATED, becomes SENT when the email to the customer has
been written (``sent_at`` set from the server clock), can be marked
AWAITING_RESPONSE while the customer's answer is pending or incomplete,
and becomes CLOSED automatically: the application of a plan closes it,
in the same transaction, when every indicator of the request has an
applied block or exception, counting all its applied plans
(``plan_application_service``). While one indicator is still pending or
has no decision the request stays open. A CLOSED request has no
transition left: no new plan can be created or applied for it.
Requests created before SENT was in use go directly from CREATED to
AWAITING_RESPONSE: that transition stays valid.
"""

from datetime import UTC, datetime

from secure_ioc_agent.backend.models import (
    ValidationRequest,
    ValidationRequestStatus,
)

_ALLOWED_TRANSITIONS: dict[
    ValidationRequestStatus, frozenset[ValidationRequestStatus]
] = {
    ValidationRequestStatus.CREATED: frozenset(
        {
            ValidationRequestStatus.SENT,
            ValidationRequestStatus.AWAITING_RESPONSE,
            ValidationRequestStatus.CLOSED,
        }
    ),
    ValidationRequestStatus.SENT: frozenset(
        {
            ValidationRequestStatus.AWAITING_RESPONSE,
            ValidationRequestStatus.CLOSED,
        }
    ),
    ValidationRequestStatus.AWAITING_RESPONSE: frozenset(
        {ValidationRequestStatus.CLOSED}
    ),
    ValidationRequestStatus.CLOSED: frozenset(),
}

# States in which the customer has been asked and has not been closed:
# both count as "waiting for an answer" in the consoles.
OPEN_REQUEST_STATUSES = (
    ValidationRequestStatus.SENT,
    ValidationRequestStatus.AWAITING_RESPONSE,
)


class RequestTransitionError(ValueError):
    """Raised when a request cannot move to the requested status."""


def can_transition(
    current: ValidationRequestStatus,
    target: ValidationRequestStatus,
) -> bool:
    """Return whether the transition is allowed."""
    return target in _ALLOWED_TRANSITIONS[current]


def change_request_status(
    validation_request: ValidationRequest,
    target: ValidationRequestStatus,
    at_time: datetime | None = None,
) -> None:
    """Move a request to a new status; SENT requires the server time."""
    current = validation_request.status

    if not can_transition(current, target):
        raise RequestTransitionError(
            f"Validation request {validation_request.id} cannot move "
            f"from {current.value} to {target.value}"
        )

    if target is ValidationRequestStatus.SENT:
        if at_time is None or at_time.tzinfo is None:
            raise RequestTransitionError(
                "A sent request needs a timezone-aware server timestamp"
            )

        validation_request.sent_at = at_time.astimezone(UTC)

    validation_request.status = target
