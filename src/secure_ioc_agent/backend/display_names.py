"""Validation of the display name shown in the consoles and emails."""

import unicodedata

from secure_ioc_agent.backend.account_models import AccountError
from secure_ioc_agent.backend.operator_accounts import MAX_DISPLAY_NAME_LENGTH

MIN_DISPLAY_NAME_LENGTH = 2
# Visible letters required in a name, fillers and marks excluded.
MIN_DISPLAY_NAME_LETTERS = 2
# Combining marks allowed on one letter: enough for Vietnamese (a letter
# with two accents), not for a pile of marks that covers nearby text.
MAX_COMBINING_MARKS_PER_LETTER = 2
_DISPLAY_NAME_MESSAGE = (
    f"Display name must be {MIN_DISPLAY_NAME_LENGTH} to "
    f"{MAX_DISPLAY_NAME_LENGTH} printable characters on one line, "
    f"with at least {MIN_DISPLAY_NAME_LETTERS} visible letters"
)
# Characters that Python counts as printable (several as letters) but
# that show nothing: Hangul fillers, the blank braille pattern and the
# combining grapheme joiner. Zero-width and joiner characters are listed
# too, although isprintable already refuses them (format characters).
_INVISIBLE_NAME_CHARACTERS = frozenset(
    {
        "\u115f",  # HANGUL CHOSEONG FILLER
        "\u1160",  # HANGUL JUNGSEONG FILLER
        "\u3164",  # HANGUL FILLER
        "\uffa0",  # HALFWIDTH HANGUL FILLER
        "\u2800",  # BRAILLE PATTERN BLANK
        "\u034f",  # COMBINING GRAPHEME JOINER
        "\u180e",  # MONGOLIAN VOWEL SEPARATOR
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER
        "\u200d",  # ZERO WIDTH JOINER
        "\u2060",  # WORD JOINER
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE
    }
)


def normalize_display_name(raw_value: object) -> str:
    """Return the name and surname of a person, on one printable line.

    Surrounding spaces are removed and inner runs of spaces become one.
    Control, formatting and bidirectional characters (line breaks, tabs,
    zero-width spaces, direction overrides) are refused: ``isprintable``
    is false for all of them. Fillers that print as nothing are refused
    too, at least two visible letters are required, and each letter may
    carry at most two combining marks (accents written as separate
    characters), so names such as "Niccolò" or "Ćosić" stay valid.
    """
    if not isinstance(raw_value, str):
        raise AccountError(_DISPLAY_NAME_MESSAGE)

    # Split on the plain space only: tabs and line breaks stay in the
    # text and are refused below.
    name = " ".join(part for part in raw_value.split(" ") if part)

    if (
        not MIN_DISPLAY_NAME_LENGTH <= len(name) <= MAX_DISPLAY_NAME_LENGTH
        or not name.isprintable()
        or any(character in _INVISIBLE_NAME_CHARACTERS for character in name)
        or not _combining_marks_are_bounded(name)
        or sum(1 for character in name if character.isalpha())
        < MIN_DISPLAY_NAME_LETTERS
    ):
        raise AccountError(_DISPLAY_NAME_MESSAGE)

    return name


def stored_display_name(raw_value: object) -> str | None:
    """Return a name read from auth.db only if it is still valid.

    The column can be written without manage_accounts (for example with
    a SQLite client): a value that normalize_display_name refuses is
    treated as no name, so the consoles fall back to the account ID.
    """
    if raw_value is None:
        return None

    try:
        return normalize_display_name(raw_value)
    except AccountError:
        return None


def _combining_marks_are_bounded(name: str) -> bool:
    """Return whether every mark follows a letter, at most two in a row."""
    consecutive = 0
    previous_is_letter = False

    for character in name:
        if unicodedata.category(character).startswith("M"):
            consecutive += 1

            if (
                not previous_is_letter
                or consecutive > MAX_COMBINING_MARKS_PER_LETTER
            ):
                return False
        else:
            consecutive = 0
            previous_is_letter = character.isalpha()

    return True
