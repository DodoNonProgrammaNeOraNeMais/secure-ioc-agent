"""Deterministic extraction of the customer's own words about an indicator.

The motivation of an exception is never written by the model: the server
quotes the sentences of the stored message that cite the indicator. The
model never reads message bodies, so the quotation is stored in the plan
payload (covered by its hash) and shown only to humans, as text.

Extraction rules, applied to the stored body:

* the body is divided into blocks: paragraphs separated by blank lines,
  and inside a paragraph every list item (a line starting with ``-``,
  ``*``, ``•`` or ``1.`` / ``1)``) starts a new block; the other lines of
  a block are joined with a space, so a sentence wrapped over several
  lines stays whole;
* each block is divided into sentences after ``.``, ``!``, ``?`` or
  ``…`` followed by white space (the dots inside an IPv4 address are not
  followed by a space and never split a sentence);
* a sentence cites the indicator when the same extraction used by the
  eligibility check finds it there, defanged forms included;
* in each block, the quotation starts at the first sentence that cites
  the indicator and continues with the following sentences of the same
  block, as long as they cite no other indicator and the quotation stays
  within ``MAX_STATEMENT_LENGTH``; when the citing sentence contains
  nothing but the indicator, the previous sentence of the block (if it
  cites no other indicator) is included too;
* an indicator cited in several blocks yields every quotation, in text
  order, joined by `` […] ``: a list at the top of a message and the
  explanation further down are both kept;
* white space is collapsed to single spaces, control and bidirectional
  characters are escaped as ``\\uXXXX`` and the result is cut to
  ``MAX_STATEMENT_LENGTH`` characters with an explicit ``…``.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass

from secure_ioc_agent.harness.console_text import (
    normalize_line_endings,
    printable_for_console,
)
from secure_ioc_agent.ingestion.defang import refang
from secure_ioc_agent.ingestion.indicator import Indicator
from secure_ioc_agent.ingestion.indicator_extractor import extract_indicators

MAX_STATEMENT_LENGTH = 400
OCCURRENCE_SEPARATOR = " […] "
TRUNCATION_MARK = "…"

_BLANK_LINE = re.compile(r"\n[ \t]*\n")
_LIST_ITEM_START = re.compile(r"^\s*(?:[-*•]|\d{1,3}[.)])\s")
_SENTENCE_BOUNDARY = re.compile(r"(?<=[.!?…])\s+")
_WHITE_SPACE = re.compile(r"\s+")
_IOC_TEXT = re.compile(
    r"[0-9A-Fa-f]{64}|\d{1,3}(?:\.\d{1,3}){3}"
)
_WORD = re.compile(r"[^\W\d_]{3,}")
# Shortest cut kept when truncating at a space instead of mid-word.
_MIN_WORD_CUT = MAX_STATEMENT_LENGTH - 40


@dataclass(frozen=True, slots=True)
class CustomerStatement:
    """Quotation of the customer's message about one indicator."""

    message_id: str
    text: str

    def to_payload(self) -> dict[str, str]:
        """Return the canonical form stored in the plan payload."""
        return {
            "message_id": self.message_id,
            "text": self.text,
        }


def extract_customer_statement(
    body_text: str,
    indicator: Indicator,
) -> str | None:
    """Return the quotation about one indicator, or None when not cited."""
    pieces = _quoted_pieces(body_text, indicator, _display)

    if not pieces:
        return None

    return _bounded(OCCURRENCE_SEPARATOR.join(pieces))


def extract_raw_customer_statement(
    body_text: str,
    indicator: Indicator,
) -> str | None:
    """Return the same quotation before escaping and truncation.

    It selects exactly the sentences of ``extract_customer_statement``
    but keeps invisible characters as they are and is never cut: it is
    meant for deterministic classification, never for display.
    """
    pieces = _quoted_pieces(body_text, indicator, _collapsed)

    if not pieces:
        return None

    return OCCURRENCE_SEPARATOR.join(pieces)


def _quoted_pieces(
    body_text: str,
    indicator: Indicator,
    render: Callable[[str], str],
) -> list[str]:
    """Return the distinct quotations of every block, in text order."""
    pieces: list[str] = []

    for block in _blocks(body_text):
        piece = _quote_from_block(block, indicator, render)

        if piece is not None and piece not in pieces:
            pieces.append(piece)

    return pieces


def statement_from_operation(
    operation: dict[str, object],
) -> CustomerStatement | None:
    """Read the quotation stored in one plan operation, if well formed."""
    raw_statement = operation.get("customer_statement")

    if not isinstance(raw_statement, dict):
        return None

    message_id = raw_statement.get("message_id")
    text = raw_statement.get("text")

    if (
        not isinstance(message_id, str)
        or not isinstance(text, str)
        or not message_id
        or not text.strip()
    ):
        return None

    return CustomerStatement(message_id=message_id, text=text)


def _blocks(body_text: str) -> list[list[str]]:
    """Return the sentences of every block of the message."""
    blocks: list[list[str]] = []

    for paragraph in _BLANK_LINE.split(normalize_line_endings(body_text)):
        current: list[str] = []

        for line in paragraph.split("\n"):
            if _LIST_ITEM_START.match(line) and current:
                blocks.append(_sentences(" ".join(current)))
                current = []

            if line.strip():
                current.append(line.strip())

        if current:
            blocks.append(_sentences(" ".join(current)))

    return blocks


def _sentences(block_text: str) -> list[str]:
    """Split one block into sentences with collapsed white space."""
    return [
        _WHITE_SPACE.sub(" ", sentence).strip()
        for sentence in _SENTENCE_BOUNDARY.split(block_text)
        if sentence.strip()
    ]


def _quote_from_block(
    sentences: list[str],
    indicator: Indicator,
    render: Callable[[str], str],
) -> str | None:
    """Return the quotation of one block, or None when it is not cited."""
    cited = [_cited(sentence) for sentence in sentences]
    start = next(
        (
            index
            for index, indicators in enumerate(cited)
            if indicator in indicators
        ),
        None,
    )

    if start is None:
        return None

    first = start

    if (
        _is_bare(sentences[start])
        and start > 0
        and not cited[start - 1]
    ):
        first = start - 1

    chosen = sentences[first : start + 1]
    # Lengths are measured on the displayed form whatever the render, so
    # the raw and the displayed quotation select the same sentences.
    length = len(_display(" ".join(chosen)))

    for index in range(start + 1, len(sentences)):
        if cited[index] - {indicator}:
            break

        added = len(_display(sentences[index])) + 1

        if length + added > MAX_STATEMENT_LENGTH:
            break

        chosen.append(sentences[index])
        length += added

    return render(" ".join(chosen))


def _cited(sentence: str) -> set[Indicator]:
    """Return the indicators cited in one sentence, defanged included."""
    return set(extract_indicators(refang(sentence)))


def _is_bare(sentence: str) -> bool:
    """Return whether a sentence contains no word besides indicators."""
    return _WORD.search(_IOC_TEXT.sub(" ", refang(sentence))) is None


def _display(text: str) -> str:
    """Escape control and bidirectional characters of quoted text."""
    return printable_for_console(_WHITE_SPACE.sub(" ", text).strip())


def _collapsed(text: str) -> str:
    """Collapse white space without escaping any character."""
    return _WHITE_SPACE.sub(" ", text).strip()


def _bounded(text: str) -> str:
    """Cut a quotation to the maximum length with an explicit mark."""
    if len(text) <= MAX_STATEMENT_LENGTH:
        return text

    cut = text[: MAX_STATEMENT_LENGTH - len(TRUNCATION_MARK)]
    space = cut.rfind(" ")

    if space >= _MIN_WORD_CUT:
        cut = cut[:space]

    return cut.rstrip() + TRUNCATION_MARK
