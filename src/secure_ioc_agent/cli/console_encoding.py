"""Deterministic UTF-8 configuration for command-line interfaces."""

import sys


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
