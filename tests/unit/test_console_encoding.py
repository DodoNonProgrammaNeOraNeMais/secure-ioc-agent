from secure_ioc_agent.cli.console_encoding import (
    _configure_stream,
)


class FakeReconfigurableStream:
    """Record one stream reconfiguration request."""

    def __init__(self) -> None:
        self.calls: list[
            dict[str, str | None]
        ] = []

    def reconfigure(
        self,
        *,
        encoding: str | None = None,
        errors: str | None = None,
    ) -> None:
        self.calls.append(
            {
                "encoding": encoding,
                "errors": errors,
            }
        )


class NonReconfigurableStream:
    """Represent a stream without reconfigure support."""


def test_configures_stream_as_utf8() -> None:
    stream = FakeReconfigurableStream()

    _configure_stream(
        stream,
        errors="strict",
    )

    assert stream.calls == [
        {
            "encoding": "utf-8",
            "errors": "strict",
        }
    ]


def test_configures_stderr_error_policy() -> None:
    stream = FakeReconfigurableStream()

    _configure_stream(
        stream,
        errors="backslashreplace",
    )

    assert stream.calls == [
        {
            "encoding": "utf-8",
            "errors": "backslashreplace",
        }
    ]


def test_ignores_non_reconfigurable_stream() -> None:
    _configure_stream(
        NonReconfigurableStream(),
        errors="strict",
    )