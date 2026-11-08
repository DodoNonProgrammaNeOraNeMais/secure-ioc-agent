"""Deterministic extraction of supported IOC candidates from plain text."""

import re

from secure_ioc_agent.ingestion.indicator import Indicator
from secure_ioc_agent.ingestion.indicator_validator import (
    IndicatorValidationError,
)

_CANDIDATE_PATTERN = re.compile(
    r"(?P<SHA256>(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f]))"
    r"|"
    r"(?P<IPV4>(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d))"
)


class IndicatorExtractionError(ValueError):
    """Raised when indicator extraction receives unsupported input."""


def extract_indicators(text: object) -> list[Indicator]:
    """Extract unique supported indicators in their original text order."""
    if not isinstance(text, str):
        raise IndicatorExtractionError("Text to analyze must be a string")

    indicators: list[Indicator] = []
    seen: set[Indicator] = set()

    for match in _CANDIDATE_PATTERN.finditer(text):
        indicator_type = match.lastgroup
        candidate = match.group()

        if indicator_type is None:
            continue

        try:
            indicator = Indicator.from_raw(
                indicator_type=indicator_type,
                value=candidate,
            )
        except IndicatorValidationError:
            continue

        if indicator in seen:
            continue

        seen.add(indicator)
        indicators.append(indicator)

    return indicators