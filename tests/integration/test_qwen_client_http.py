import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import (
    BaseHTTPRequestHandler,
    ThreadingHTTPServer,
)
from typing import ClassVar

import pytest

from secure_ioc_agent.providers.models import (
    ModelMessage,
    ModelProviderResponseError,
)
from secure_ioc_agent.providers.qwen_client import (
    QwenClientConfiguration,
    QwenOpenAICompatibleProvider,
)


class FakeQwenHandler(BaseHTTPRequestHandler):
    """Minimal OpenAI-compatible test endpoint."""

    response_status: ClassVar[int] = 200
    response_payload: ClassVar[object] = {}
    last_path: ClassVar[str | None] = None
    last_authorization: ClassVar[str | None] = None
    last_request_payload: ClassVar[object] = None

    def do_POST(self) -> None:
        """Handle one synthetic chat-completions request."""
        content_length = int(
            self.headers.get("Content-Length", "0")
        )
        raw_body = self.rfile.read(content_length)

        type(self).last_path = self.path
        type(self).last_authorization = (
            self.headers.get("Authorization")
        )
        type(self).last_request_payload = json.loads(
            raw_body.decode("utf-8")
        )

        encoded_response = json.dumps(
            type(self).response_payload
        ).encode("utf-8")

        self.send_response(type(self).response_status)
        self.send_header(
            "Content-Type",
            "application/json",
        )
        self.send_header(
            "Content-Length",
            str(len(encoded_response)),
        )
        self.end_headers()
        self.wfile.write(encoded_response)

    def log_message(
        self,
        format: str,
        *args: object,
    ) -> None:
        """Suppress HTTP test-server logs."""
        del format, args


@contextmanager
def run_fake_qwen_server(
    payload: object,
    status: int = 200,
) -> Iterator[str]:
    """Run an isolated local HTTP test server."""
    FakeQwenHandler.response_payload = payload
    FakeQwenHandler.response_status = status
    FakeQwenHandler.last_path = None
    FakeQwenHandler.last_authorization = None
    FakeQwenHandler.last_request_payload = None

    server = ThreadingHTTPServer(
        ("127.0.0.1", 0),
        FakeQwenHandler,
    )
    thread = threading.Thread(
        target=server.serve_forever,
        daemon=True,
    )
    thread.start()

    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

def create_provider(
    base_url: str,
) -> QwenOpenAICompatibleProvider:
    """Create a provider for the fake local endpoint."""
    return QwenOpenAICompatibleProvider(
        QwenClientConfiguration(
            base_url=base_url,
            api_key="synthetic-test-key",
            model="synthetic-qwen-model",
            timeout_seconds=5.0,
            max_output_tokens=256,
            temperature=0.0,
        )
    )


def test_calls_local_openai_compatible_endpoint() -> None:
    response_payload = {
        "model": "synthetic-qwen-model",
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": (
                        '{"status":"PENDING"}'
                    ),
                },
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": 12,
            "completion_tokens": 5,
            "total_tokens": 17,
        },
    }

    with run_fake_qwen_server(
        response_payload
    ) as base_url:
        provider = create_provider(base_url)

        result = provider.complete(
            (
                ModelMessage(
                    role="system",
                    content="Return JSON only.",
                ),
                ModelMessage(
                    role="user",
                    content="Analizza la risposta.",
                ),
            )
        )

    assert result.provider == "openai-compatible-local"
    assert result.model == "synthetic-qwen-model"
    assert result.content == '{"status":"PENDING"}'
    assert result.finish_reason == "stop"
    assert result.usage.input_tokens == 12
    assert result.usage.output_tokens == 5
    assert result.usage.total_tokens == 17
    assert result.duration_ms >= 0

    assert FakeQwenHandler.last_path == (
        "/v1/chat/completions"
    )
    assert FakeQwenHandler.last_authorization == (
        "Bearer synthetic-test-key"
    )
    assert FakeQwenHandler.last_request_payload == {
        "model": "synthetic-qwen-model",
        "messages": [
            {
                "role": "system",
                "content": "Return JSON only.",
            },
            {
                "role": "user",
                "content": "Analizza la risposta.",
            },
        ],
        "temperature": 0.0,
        "max_tokens": 256,
        "stream": False,
    }


@pytest.mark.parametrize(
    "response_payload",
    [
        {},
        {
            "model": "synthetic-qwen-model",
            "choices": [],
            "usage": {
                "prompt_tokens": 1,
                "completion_tokens": 1,
                "total_tokens": 2,
            },
        },
        {
            "model": "synthetic-qwen-model",
            "choices": [
                {
                    "message": {
                        "content": "",
                    },
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": 1,
                "completion_tokens": 1,
                "total_tokens": 2,
            },
        },
        {
            "model": "synthetic-qwen-model",
            "choices": [
                {
                    "message": {
                        "content": "{}",
                    },
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": 1,
                "completion_tokens": 1,
                "total_tokens": 99,
            },
        },
    ],
)
def test_rejects_invalid_model_response(
    response_payload: object,
) -> None:
    with run_fake_qwen_server(
        response_payload
    ) as base_url:
        provider = create_provider(base_url)

        with pytest.raises(
            ModelProviderResponseError
        ):
            provider.complete(
                (
                    ModelMessage(
                        role="user",
                        content="Test",
                    ),
                )
            )


def test_rejects_http_error() -> None:
    with run_fake_qwen_server(
        {"error": "synthetic failure"},
        status=500,
    ) as base_url:
        provider = create_provider(base_url)

        with pytest.raises(
            ModelProviderResponseError,
            match="HTTP 500",
        ):
            provider.complete(
                (
                    ModelMessage(
                        role="user",
                        content="Test",
                    ),
                )
            )