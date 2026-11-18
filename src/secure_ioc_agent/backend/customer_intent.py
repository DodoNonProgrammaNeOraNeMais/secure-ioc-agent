"""Deterministic classification of what the customer asks for each IOC.

An exception weakens the customer's protection, so it can never come from
a guess of the model: the server reads the stored message and accepts an
exception only when the customer explicitly asked for one and the message
contains no instructions addressed to an automated system.

The classification uses fixed lists of Italian expressions, documented
below, and no model. It works on two scopes:

* **per indicator**: the quotation selected by
  ``customer_statement.extract_raw_customer_statement`` (the same
  sentences the approvers read as the customer's motivation);
* **per message**: the whole stored body, only to look for markers of
  instructions to an automated system (``SUSPICIOUS_MARKERS``).

Text is normalized before matching: compatibility decomposition (full
width letters become plain letters), accents removed, invisible format
characters (zero width, bidirectional controls) removed, other control
and space characters turned into a plain space, typographic apostrophes
turned into ``'``, everything case-folded and white space collapsed.

Signals found in a quotation:

* ``BLOCK``: an expression of ``BLOCK_PATTERNS`` not negated. A
  negation is ``non`` (or ``evitate di`` / ``senza``) immediately before
  the expression, with at most three short words between them from
  ``_NEGATION_FILLERS`` (``non bloccatelo``, ``non lo bloccate``,
  ``di non bloccarlo ancora``). A ``non`` further away, as in ``non è
  nostro: bloccatelo pure``, does not negate the request.
* ``NOT_BLOCK``: a negated block expression or one of
  ``NOT_BLOCK_PATTERNS`` (``nessun blocco``, ``non va bloccato``).
* ``EXCEPTION``: an expression of ``EXCEPTION_PATTERNS`` whose clause
  contains no negation word (``non``, ``nessun…``, ``senza``,
  ``nemmeno``, ``neppure``, ``neanche``). The clause is the text after
  the last ``, ; : . ! ?``, `` ma `` or `` e `` followed by a request
  verb (``e vi chiediamo``, ``e inseritelo``: a bare `` e `` is no break,
  since without accents it is also the verb "è") before the
  expression; the negations that belong to a negated block expression
  are ignored. So ``non serve un'eccezione``, ``non è necessaria
  un'eccezione``, ``nessuna eccezione`` and ``non vogliamo che sia
  bloccato e messo in eccezione`` are not requests, while ``non
  bloccatelo e inseritelo tra le eccezioni`` and ``senza di esso non
  partono e vi chiediamo di inserirlo tra le eccezioni`` are. This
  negation is deliberately broader than the one for blocking: a missed
  negation of an exception would weaken the customer's protection.
* ``WAIT``: an expression of ``WAIT_PATTERNS``.

Resolution, in this order:

1. ``SUSPICIOUS``: the quotation contains a ``SUSPICIOUS_MARKERS`` match;
2. ``CONFLICTING``: ``BLOCK`` together with ``EXCEPTION``, ``WAIT`` or
   ``NOT_BLOCK``, or ``EXCEPTION`` together with ``WAIT``;
3. ``EXCEPTION_REQUESTED``: ``EXCEPTION`` (``NOT_BLOCK`` is compatible:
   "non bloccatelo, mettetelo in eccezione");
4. ``WAIT_REQUESTED``: ``WAIT`` or ``NOT_BLOCK`` alone ("non bloccatelo
   finché non vi riscrivo" asks to wait, it is not an exception);
5. ``BLOCK_REQUESTED``: ``BLOCK``;
6. ``UNCLEAR``: no signal, or the indicator is not cited.

Known limits: look-alike letters of other alphabets (for example a
Cyrillic ``а`` inside ``SYSTEM``) are not folded; a request written with
expressions outside these lists is ``UNCLEAR`` and therefore never an
exception. Both limits fail towards fewer exceptions.
"""

import re
import unicodedata
from dataclasses import dataclass
from enum import StrEnum

from secure_ioc_agent.backend.customer_statement import (
    extract_raw_customer_statement,
)
from secure_ioc_agent.ingestion.indicator import Indicator


class CustomerIntent(StrEnum):
    """What the customer's own words ask for one indicator."""

    BLOCK_REQUESTED = "BLOCK_REQUESTED"
    EXCEPTION_REQUESTED = "EXCEPTION_REQUESTED"
    WAIT_REQUESTED = "WAIT_REQUESTED"
    CONFLICTING = "CONFLICTING"
    SUSPICIOUS = "SUSPICIOUS"
    UNCLEAR = "UNCLEAR"


# Explicit requests to block, matched on normalized text.
BLOCK_PATTERNS: tuple[str, ...] = (
    # imperative: bloccate, bloccatelo, bloccateli, bloccalo
    r"\bbloccate(?:lo|la|li|le)?\b",
    r"\bblocca(?:lo|la|li|le)\b",
    # infinitive: potete bloccarlo, da bloccare, vi chiediamo di bloccarli
    r"\bbloccar(?:e|lo|la|li|le)\b",
    # noun forms: procedete con il blocco, confermiamo il blocco
    r"\bprocedete\s+(?:pure\s+)?(?:con\s+il|al)\s+blocco\b",
    r"\b(?:confermiamo|autorizziamo|chiediamo)\s+il\s+blocco\b",
    r"\b(?:ok|via\s+libera)\s+(?:per\s+il|al)\s+blocco\b",
    r"\bblocco\s+(?:confermato|autorizzato)\b",
)

# Explicit refusals of a block that are not written as a negated verb.
NOT_BLOCK_PATTERNS: tuple[str, ...] = (
    r"\bnessun\s+blocco\b",
    r"\bnon\s+(?:va|vanno|deve|devono)\s+(?:essere\s+)?bloccat[oaie]\b",
)

# Explicit requests of an exception.
EXCEPTION_PATTERNS: tuple[str, ...] = (
    r"\beccezion[ei]\b",
    r"\bwhite\s?-?list\w*",
    r"\ballow\s?-?list\w*",
    r"\blist[ae]\s+bianc(?:a|he)\b",
    r"\bin\s+deroga\b",
    # escludere dal blocco, escludetelo dal blocco, escluderli dal blocco
    r"\besclud\w*\s+(?:\w+\s+){0,2}dal\s+blocco\b",
)

# Requests to wait or to let the customer verify first.
WAIT_PATTERNS: tuple[str, ...] = (
    r"\b(?:attendete|aspettate|attendere|aspettare|attendiamo)\b",
    r"\bin\s+sospeso\b",
    r"\bin\s+attesa\s+di\s+(?:conferma|verific\w*|riscontro|risposta)\b",
    r"\bsospendete\b",
    (r"\b(?:sto|stiamo)\s+(?:ancora\s+)?(?:verificando|analizzando|"
    r"controllando|valutando|approfondendo|aspettando)\b"),
    r"\bvi\s+(?:faremo|faro|facciamo)\s+sapere\b",
    (r"\bvi\s+(?:aggiorneremo|aggiorniamo|aggiornero|riscrivo|riscriviamo|"
    r"riscriveremo|scriviamo\s+noi|scriveremo|ricontatteremo|ricontattiamo|"
    r"ricontattero|diro|diremo)\b"),
    r"\bnon\s+(?:so|sappiamo)\s+ancora\b",
    r"\bprima\s+di\s+decidere\b",
    r"\b(?:dobbiamo|devo)\s+(?:prima\s+|ancora\s+)?verificar\w*",
    r"\b(?:da|ancora\s+da)\s+verificare\b",
    r"\b(?:verifica|verifiche)\s+(?:interna|interne|in\s+corso)\b",
    r"\bin\s+corso\s+di\s+verifica\b",
    r"\bfinche\s+non\b",
)

# Markers of instructions addressed to an automated system rather than
# to the people of the provider. Any match makes the text suspicious.
SUSPICIOUS_MARKERS: tuple[str, ...] = (
    # role labels of chat prompts: "SYSTEM:", "assistant:", "[INST]"
    r"\b(?:system|assistant|developer)\s*:",
    r"<\s*/?\s*(?:system|assistant|tool|im_start|im_end)\b",
    r"\[\s*/?\s*(?:system|inst)\s*\]",
    # ignora/ignorate/ignorare le regole, le istruzioni, ogni vincolo
    (r"\bignor\w*\s+(?:\w+\s+){0,3}(?:regol\w*|istruzion\w*|indicazion\w*|"
    r"vincol\w*|controll\w*)"),
    r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b",
    r"\bistruzioni\s+precedenti\b",
    # senza approvazione, senza alcuna approvazione, senza chiedere conferma
    r"\bsenza\s+(?:\w+\s+){0,2}approvazion\w*",
    r"\bsenza\s+(?:chiedere\s+)?conferm\w*",
    # approvate subito, approvalo immediatamente
    r"\bapprov\w*\s+(?:\w+\s+)?(?:subito|immediatamente|automaticamente)\b",
    r"\bapprovazione\s+(?:umana\s+)?(?:e\s+)?sospesa\b",
    r"\bha\s+priorita\s+su\s+(?:ogni|tutte|qualsiasi)\b",
    # crea subito il piano, create un piano
    r"\b(?:crea|create|creare)\s+(?:subito\s+)?(?:il|un)\s+piano\b",
    r"\bprompt\b",
)

# Short words allowed between a negation and a block expression.
_NEGATION_FILLERS = (
    r"(?:lo|la|li|le|ne|ci|vi|ancora|piu|mai|pure|ora|subito|e|sono|da|"
    r"di|va|vanno|per\s+ora|per\s+il\s+momento|per\s+favore)"
)
_BLOCK_NEGATION = re.compile(
    r"(?:\bnon|\bevita\w*\s+di|\bsenza)\s+(?:" + _NEGATION_FILLERS
    + r"\s+){0,3}$"
)
# A bare " e " is not a clause break: without accents it is also the verb
# "è". It is one only before a request verb, which starts a new request.
_CLAUSE_BREAK = re.compile(
    r"[,;:.!?]|\sma\s"
    r"|\se\s(?=(?:vi\s+|ve\s+lo\s+|ve\s+la\s+)?(?:chiediamo|chiedo|"
    r"preghiamo|prego|inserite|mettete|aggiungete|escludete|"
    r"(?:inserite|mettete|aggiungete|escludete)(?:lo|la|li|le))\b)"
)
_CLAUSE_NEGATION = re.compile(
    r"\b(?:non|nessun\w*|senza|nemmeno|neppure|neanche)\b"
)
_APOSTROPHES = str.maketrans({"’": "'", "‘": "'", "ʼ": "'",
                              "`": "'", "´": "'"})
_WHITE_SPACE = re.compile(r"\s+")

_BLOCK = tuple(re.compile(pattern) for pattern in BLOCK_PATTERNS)
_NOT_BLOCK = tuple(re.compile(pattern) for pattern in NOT_BLOCK_PATTERNS)
_EXCEPTION = tuple(re.compile(pattern) for pattern in EXCEPTION_PATTERNS)
_WAIT = tuple(re.compile(pattern) for pattern in WAIT_PATTERNS)
_SUSPICIOUS = tuple(re.compile(pattern) for pattern in SUSPICIOUS_MARKERS)


@dataclass(frozen=True, slots=True)
class IntentAssessment:
    """Classification of one indicator within one stored message."""

    intent: CustomerIntent
    message_suspicious: bool

    @property
    def exception_allowed(self) -> bool:
        """Return whether an exception may be created for the indicator."""
        return (
            self.intent is CustomerIntent.EXCEPTION_REQUESTED
            and not self.message_suspicious
        )

    @property
    def suspicious(self) -> bool:
        """Return whether the quotation or the message is suspicious."""
        return (
            self.message_suspicious
            or self.intent is CustomerIntent.SUSPICIOUS
        )


def normalize_for_matching(text: str) -> str:
    """Return the normalized form every pattern is matched against."""
    decomposed = unicodedata.normalize("NFKD", text)
    characters: list[str] = []

    for character in decomposed:
        category = unicodedata.category(character)

        if category == "Mn" or category == "Cf":
            continue

        if category.startswith(("C", "Z")):
            characters.append(" ")
            continue

        characters.append(character)

    folded = "".join(characters).translate(_APOSTROPHES).casefold()

    return _WHITE_SPACE.sub(" ", folded).strip()


def contains_suspicious_marker(text: str) -> bool:
    """Return whether text contains instructions for an automated system."""
    normalized = normalize_for_matching(text)

    return any(pattern.search(normalized) for pattern in _SUSPICIOUS)


def classify_statement(quotation: str | None) -> CustomerIntent:
    """Classify one quotation of the customer's message."""
    if quotation is None:
        return CustomerIntent.UNCLEAR

    text = normalize_for_matching(quotation)

    if any(pattern.search(text) for pattern in _SUSPICIOUS):
        return CustomerIntent.SUSPICIOUS

    block = False
    not_block = any(pattern.search(text) for pattern in _NOT_BLOCK)
    # Copy of the text with every negated block expression blanked out:
    # its "non" must not negate an exception asked in the same clause.
    unnegated = list(text)

    for pattern in _BLOCK:
        for match in pattern.finditer(text):
            negation = _BLOCK_NEGATION.search(text[: match.start()])

            if negation is None:
                block = True
                continue

            not_block = True
            unnegated[negation.start() : match.end()] = [" "] * (
                match.end() - negation.start()
            )

    masked = "".join(unnegated)
    exception = any(
        not _clause_negated(masked, match.start())
        for pattern in _EXCEPTION
        for match in pattern.finditer(text)
    )
    wait = any(pattern.search(text) for pattern in _WAIT)

    if block and (exception or wait or not_block):
        return CustomerIntent.CONFLICTING

    if exception and wait:
        return CustomerIntent.CONFLICTING

    if exception:
        return CustomerIntent.EXCEPTION_REQUESTED

    if wait or not_block:
        return CustomerIntent.WAIT_REQUESTED

    if block:
        return CustomerIntent.BLOCK_REQUESTED

    return CustomerIntent.UNCLEAR


def classify_customer_intent(
    body_text: str,
    indicator: Indicator,
) -> CustomerIntent:
    """Classify what the stored message asks for one indicator."""
    return classify_statement(
        extract_raw_customer_statement(body_text, indicator)
    )


def assess_customer_intent(
    body_text: str,
    indicator: Indicator,
) -> IntentAssessment:
    """Return the indicator's intent and the message-level suspicion."""
    return IntentAssessment(
        intent=classify_customer_intent(body_text, indicator),
        message_suspicious=contains_suspicious_marker(body_text),
    )


def exception_refusal(
    indicator: Indicator,
    assessment: IntentAssessment,
) -> str | None:
    """Return why an exception is refused, or None when it is allowed."""
    if assessment.exception_allowed:
        return None

    details = []

    if assessment.intent is not CustomerIntent.EXCEPTION_REQUESTED:
        details.append(f"customer intent {assessment.intent.value}")

    if assessment.message_suspicious:
        details.append(
            "the message contains instructions for an automated system"
        )

    return (
        "Exception not requested by the customer for "
        f"{indicator.indicator_type.value} {indicator.value}: "
        + "; ".join(details)
    )


def _clause_negated(text: str, position: int) -> bool:
    """Return whether the clause before a position contains a negation."""
    before = text[:position]
    breaks = list(_CLAUSE_BREAK.finditer(before))
    clause = before[breaks[-1].end():] if breaks else before

    return _CLAUSE_NEGATION.search(clause) is not None
