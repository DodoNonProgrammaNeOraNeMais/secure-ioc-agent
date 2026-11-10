import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import ClassVar

import pytest

from secure_ioc_agent.providers.models import ModelProviderError
from secure_ioc_agent.providers.qwen_client import QwenClientConfiguration
from secure_ioc_agent.providers.qwen_tool_client import QwenToolCallingProvider
from secure_ioc_agent.providers.tool_models import (
    ModelToolDefinition,
    ToolCallingProviderError,
    ToolConversationMessage,
)


class _Recorder(BaseHTTPRequestHandler):
    """Second local server: must never receive the redirected request."""

    received: ClassVar[list[str]] = []

    def do_POST(self) -> None:
        _Recorder.received.append(self.path)
        self.send_response(500)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_arguments: object) -> None:
        return


@pytest.fixture
def redirecting_endpoint() -> Iterator[str]:
    recorder = HTTPServer(("127.0.0.1", 0), _Recorder)
    target = f"http://127.0.0.1:{recorder.server_port}/elsewhere"

    class Redirector(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_arguments: object) -> None:
            return

    redirector = HTTPServer(("127.0.0.1", 0), Redirector)

    for server in (recorder, redirector):
        threading.Thread(target=server.serve_forever, daemon=True).start()

    _Recorder.received.clear()

    try:
        yield f"http://127.0.0.1:{redirector.server_port}/v1"
    finally:
        recorder.shutdown()
        redirector.shutdown()


def test_provider_does_not_follow_redirects(
    redirecting_endpoint: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")

    provider = QwenToolCallingProvider(
        QwenClientConfiguration(
            base_url=redirecting_endpoint,
            api_key="test-key",
            model="test-model",
        )
    )

    with pytest.raises((ModelProviderError, ToolCallingProviderError)):
        provider.complete_with_tools(
            (ToolConversationMessage(role="user", content="ciao"),),
            (
                ModelToolDefinition(
                    name="noop",
                    description="No operation.",
                    input_schema={
                        "type": "object",
                        "properties": {},
                        "additionalProperties": False,
                    },
                    requires_confirmation=False,
                ),
            ),
        )

    assert _Recorder.received == []


def test_configuration_repr_hides_api_key() -> None:
    configuration = QwenClientConfiguration(
        base_url="http://127.0.0.1:8888/v1",
        api_key="secret-value",
        model="test-model",
    )

    assert "secret-value" not in repr(configuration)
