"""Typed and immutable representation of supported indicators."""

from dataclasses import dataclass
from enum import StrEnum

from secure_ioc_agent.ingestion.indicator_validator import (
    IndicatorValidationError,
    normalize_ipv4,
    normalize_sha256,
)


class IndicatorType(StrEnum):
    """Supported indicator types."""

    IPV4 = "IPV4"
    SHA256 = "SHA256"


@dataclass(frozen=True, slots=True)
class Indicator:
    """Immutable indicator with a validated and normalized value."""

    indicator_type: IndicatorType
    value: object

    def __post_init__(self) -> None:
        if not isinstance(self.indicator_type, IndicatorType):
            raise IndicatorValidationError(
                "Indicator type must be a supported IndicatorType"
            )

        if self.indicator_type is IndicatorType.IPV4:
            normalized_value = normalize_ipv4(self.value)
        elif self.indicator_type is IndicatorType.SHA256:
            normalized_value = normalize_sha256(self.value)
        else:
            raise IndicatorValidationError(
                f"Unsupported indicator type: {self.indicator_type!r}"
            )

        object.__setattr__(self, "value", normalized_value)
