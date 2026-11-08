"""Conservative validation and normalization of email addresses."""

import re

_LOCAL_PART_PATTERN = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$"
)
_DOMAIN_LABEL_PATTERN = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)


class EmailAddressValidationError(ValueError):
    """Raised when an email address is missing or malformed."""


def normalize_email_address(raw_value: object) -> str:
    """Validate an email address and lowercase only its domain."""
    if not isinstance(raw_value, str):
        raise EmailAddressValidationError(
            "Email address must be a string"
        )

    value = raw_value.strip()

    if not value:
        raise EmailAddressValidationError(
            "Email address cannot be empty"
        )

    if len(value) > 254:
        raise EmailAddressValidationError(
            "Email address exceeds 254 characters"
        )

    if value.count("@") != 1:
        raise EmailAddressValidationError(
            "Email address must contain exactly one @ character"
        )

    local_part, domain = value.rsplit("@", maxsplit=1)

    if not local_part or len(local_part) > 64:
        raise EmailAddressValidationError(
            "Email local part has an invalid length"
        )

    if (
        _LOCAL_PART_PATTERN.fullmatch(local_part) is None
        or local_part.startswith(".")
        or local_part.endswith(".")
        or ".." in local_part
    ):
        raise EmailAddressValidationError(
            "Email local part is malformed"
        )

    if not domain or len(domain) > 253:
        raise EmailAddressValidationError(
            "Email domain has an invalid length"
        )

    domain_labels = domain.split(".")

    if len(domain_labels) < 2:
        raise EmailAddressValidationError(
            "Email domain must contain at least two labels"
        )

    if any(
        _DOMAIN_LABEL_PATTERN.fullmatch(label) is None
        for label in domain_labels
    ):
        raise EmailAddressValidationError(
            "Email domain is malformed"
        )

    return f"{local_part}@{domain.lower()}"