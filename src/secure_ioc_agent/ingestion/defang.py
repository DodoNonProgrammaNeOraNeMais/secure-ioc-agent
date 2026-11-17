"""Defanged forms of IPv4 indicators, in both directions.

Analysts and customers often write 203[.]0[.]113[.]18 so that an address
cannot be clicked or resolved by mistake. Hash values contain no dots and
are never changed.
"""

_DEFANGED_DOTS = ("[.]", "(.)", "{.}", "[dot]", "(dot)")


def refang(text: str) -> str:
    """Restore the dots of indicators written in a common defanged form."""
    for defanged_dot in _DEFANGED_DOTS:
        text = text.replace(defanged_dot, ".")

    return text


def defang_ipv4(value: str) -> str:
    """Return the bracketed form of an already validated IPv4 address."""
    return value.replace(".", "[.]")
