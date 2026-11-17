"""Deterministic validation and normalization of supported IOC values."""

import re
from ipaddress import AddressValueError, IPv4Address, IPv4Network

_SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")

# Addresses that must never reach a customer's blocklist: blocking them
# would break the customer's own hosts or the network itself. Private
# RFC 1918 ranges and the documentation ranges stay allowed. Each range
# has an English description for the error and an Italian one for the
# consoles.
_NON_BLOCKABLE_IPV4_RANGES = (
    (
        IPv4Network("0.0.0.0/8"),
        "a 'this network' address (0.0.0.0/8)",
        "indirizzo di questa rete (0.0.0.0/8)",
    ),
    (
        IPv4Network("127.0.0.0/8"),
        "a loopback address (127.0.0.0/8)",
        "indirizzo di loopback (127.0.0.0/8)",
    ),
    (
        IPv4Network("169.254.0.0/16"),
        "a link-local address (169.254.0.0/16)",
        "indirizzo link-local (169.254.0.0/16)",
    ),
    (
        IPv4Network("224.0.0.0/4"),
        "a multicast address (224.0.0.0/4)",
        "indirizzo multicast (224.0.0.0/4)",
    ),
    (
        IPv4Network("240.0.0.0/4"),
        "a reserved or broadcast address (240.0.0.0/4)",
        "indirizzo riservato o di broadcast (240.0.0.0/4)",
    ),
)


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

    for network, description, _ in _NON_BLOCKABLE_IPV4_RANGES:
        if address in network:
            raise IndicatorValidationError(
                f"IPv4 address cannot be an IOC: {canonical_value} is "
                f"{description}"
            )

    return canonical_value


def non_blockable_ipv4_reason(value: str) -> str | None:
    """Return, in Italian, why a canonical IPv4 address is not an IOC.

    ``None`` when the value is not a canonical IPv4 address or is an
    address that can be blocked.
    """
    try:
        address = IPv4Address(value)
    except AddressValueError:
        return None

    if str(address) != value:
        return None

    for network, _, description in _NON_BLOCKABLE_IPV4_RANGES:
        if address in network:
            return description

    return None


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