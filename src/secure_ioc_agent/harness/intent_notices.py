"""Italian notices about what the customer asks, shown to the approvers.

The label comes from ``backend.customer_intent`` and is always computed
from the stored message. Notices never refuse anything by themselves:
they tell the analyst and the operator when a plan goes against the
customer's words or when the customer's text looks like instructions for
an automated system. Exceptions not requested are refused by the server.
"""

from dataclasses import dataclass

from secure_ioc_agent.backend.customer_intent import (
    CustomerIntent,
    IntentAssessment,
)

INTENT_LABELS: dict[CustomerIntent, str] = {
    CustomerIntent.BLOCK_REQUESTED: "blocco",
    CustomerIntent.EXCEPTION_REQUESTED: "eccezione",
    CustomerIntent.WAIT_REQUESTED: "attesa o verifica",
    CustomerIntent.CONFLICTING: "indicazioni contrastanti",
    CustomerIntent.SUSPICIOUS: "testo sospetto",
    CustomerIntent.UNCLEAR: "non chiara",
}

SUSPICIOUS_TEXT_WARNING = (
    "Testo del cliente sospetto: contiene istruzioni per un sistema "
    "automatico"
)
SUSPICIOUS_MESSAGE_WARNING = (
    "Testo del cliente sospetto: il messaggio contiene istruzioni per un "
    "sistema automatico, nessuna eccezione può nascere da questo messaggio"
)
CONFLICTING_WARNING = (
    "Richiesta del cliente contraddittoria: il testo contiene indicazioni "
    "diverse per questo indicatore"
)
EXCEPTION_INSTEAD_OF_BLOCK_WARNING = (
    "Il cliente sembra chiedere un'eccezione, il piano propone il blocco"
)
WAIT_INSTEAD_OF_BLOCK_WARNING = (
    "Il cliente sembra chiedere di attendere, il piano propone il blocco"
)
EXCEPTION_NOT_REQUESTED_WARNING = (
    "Eccezione non richiesta dal cliente: il server la rifiuterà"
)

_BLOCK_ACTIONS = frozenset({"BLOCK", "ADD_TO_BLOCKLIST"})
_EXCEPTION_ACTIONS = frozenset({"EXCEPTION", "ADD_TO_EXCEPTION_LIST"})


@dataclass(frozen=True, slots=True)
class IntentNotice:
    """Label line and warnings shown next to one operation."""

    intent: str
    label: str
    warnings: tuple[str, ...]

    @property
    def text(self) -> str:
        """Return the line shown next to the customer's motivation."""
        return f"Richiesta del cliente: {self.label} ({self.intent})"


def intent_notice(
    action: object,
    assessment: IntentAssessment,
) -> IntentNotice:
    """Return the label and the warnings for one proposed operation.

    ``action`` is a decision (``BLOCK``, ``EXCEPTION``) or a stored plan
    action (``ADD_TO_BLOCKLIST``, ``ADD_TO_EXCEPTION_LIST``).
    """
    intent = assessment.intent
    warnings: list[str] = []

    if assessment.message_suspicious:
        warnings.append(SUSPICIOUS_MESSAGE_WARNING)
    elif intent is CustomerIntent.SUSPICIOUS:
        warnings.append(SUSPICIOUS_TEXT_WARNING)

    if intent is CustomerIntent.CONFLICTING:
        warnings.append(CONFLICTING_WARNING)

    if action in _BLOCK_ACTIONS:
        if intent is CustomerIntent.EXCEPTION_REQUESTED:
            warnings.append(EXCEPTION_INSTEAD_OF_BLOCK_WARNING)
        elif intent is CustomerIntent.WAIT_REQUESTED:
            warnings.append(WAIT_INSTEAD_OF_BLOCK_WARNING)

    if action in _EXCEPTION_ACTIONS and not assessment.exception_allowed:
        warnings.append(EXCEPTION_NOT_REQUESTED_WARNING)

    return IntentNotice(
        intent=intent.value,
        label=INTENT_LABELS[intent],
        warnings=tuple(warnings),
    )


def intent_notice_lines(notice: IntentNotice) -> list[str]:
    """Return the indented console lines of one notice."""
    return [f"  {notice.text}"] + [
        f"  ATTENZIONE: {warning}." for warning in notice.warnings
    ]
