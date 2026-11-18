"""Safe rendering of untrusted text on the operator console."""


def normalize_line_endings(text: str) -> str:
    """Turn every CRLF and lone CR into LF.

    Browsers submit the lines of a textarea separated by CRLF; reading
    them as LF everywhere keeps a carriage return from ever reaching a
    check, the database, a file or a page as a control character.
    """
    return text.replace("\r\n", "\n").replace("\r", "\n")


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
