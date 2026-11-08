"""Deterministic validation and normalization of supported IOC values."""

import re
from ipaddress import AddressValueError, IPv4Address

_SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")


class IndicatorValidationError(ValueError):
    """Raised when an IOC value is empty, malformed, or unsupported."""


def normalize_ipv4(raw_value: object) -> str:
    """Validate an IPv4 address and return its canonical representation."""
    if not isinstance(raw_value, str):
        raise IndicatorValidationError("IPv4 value must be a string")

    value = raw_value.strip()

    if not value:
        raise IndicatorValidationError("IPv4 value cannot be empty")

    try:
        address = IPv4Address(value)
    except AddressValueError as exc:
        raise IndicatorValidationError(
            f"Invalid IPv4 address: {raw_value!r}"
        ) from exc

    canonical_value = str(address)

    if value != canonical_value:
        raise IndicatorValidationError(
            f"IPv4 address is not in canonical form: {raw_value!r}"
        )

    return canonical_value

def normalize_sha256(raw_value: object) -> str:
    """Validate a SHA-256 value and return its lowercase representation."""
    if not isinstance(raw_value, str):
        raise IndicatorValidationError("SHA-256 value must be a string")

    value = raw_value.strip()

    if not value:
        raise IndicatorValidationError("SHA-256 value cannot be empty")

    if _SHA256_PATTERN.fullmatch(value) is None:
        raise IndicatorValidationError(
            f"Invalid SHA-256 value: {raw_value!r}"
        )

    return value.lower()