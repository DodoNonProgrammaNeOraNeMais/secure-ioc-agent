"""Safe rendering of untrusted text on the operator console."""


def printable_for_console(text: str) -> str:
    """Escape control and invisible formatting characters, keeping new lines.

    Model output, tool arguments and stored reasons are untrusted: terminal
    escape sequences or bidirectional overrides could alter what the
    analyst sees before confirming an operation.
    """
    return "".join(
        character
        if character == "\n" or character.isprintable()
        else f"\\u{ord(character):04x}"
        for character in text
    )
