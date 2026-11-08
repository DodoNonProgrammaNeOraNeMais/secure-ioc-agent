"""Deterministic UTF-8 configuration for command-line interfaces."""

import sys
from typing import Protocol


class ReconfigurableTextStream(Protocol):
    """Text stream supporting runtime encoding configuration."""

    def reconfigure(
        self,
        *,
        encoding: str | None = None,
        errors: str | None = None,
    ) -> None:
        """Reconfigure the text stream."""
        ...


def configure_utf8_console() -> None:
    """Configure standard output and error as UTF-8 streams."""
    _configure_stream(
        sys.stdout,
        errors="strict",
    )
    _configure_stream(
        sys.stderr,
        errors="backslashreplace",
    )


def _configure_stream(
    stream: object,
    errors: str,
) -> None:
    """Configure one stream when reconfiguration is supported."""
    reconfigure = getattr(
        stream,
        "reconfigure",
        None,
    )

    if not callable(reconfigure):
        return

    reconfigure(
        encoding="utf-8",
        errors=errors,
    )