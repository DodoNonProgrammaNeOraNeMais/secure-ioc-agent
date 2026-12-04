"""OpenAI-compatible client for a locally hosted Qwen model."""

import json
import time
from dataclasses import dataclass, field
from email.message import Message
from http.client import HTTPResponse
from typing import IO
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import (
    HTTPRedirectHandler,
    OpenerDirector,
    ProxyHandler,
    Request,
    build_opener,
)

from secure_ioc_agent.providers.models import (
    ModelMessage,
    ModelProviderConnectionError,
    ModelProviderError,
    ModelProviderResponseError,
    ModelProviderTimeoutError,
    ModelResponse,
    ModelUsage,
)

PROVIDER_NAME = "openai-compatible-local"
DEFAULT_TIMEOUT_SECONDS = 60.0
DEFAULT_MAX_OUTPUT_TOKENS = 512
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_MESSAGES = 64
MAX_MESSAGE_CHARACTERS = 100_000


@dataclass(frozen=True, slots=True)
class QwenClientConfiguration:
    """Validated configuration for the local Qwen endpoint."""

    base_url: str
    api_key: str = field(repr=False)
    model: str
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS
    temperature: float = 0.0


class _RejectRedirects(HTTPRedirectHandler):
    """Refuse every HTTP redirect from the local model endpoint."""

    def redirect_request(
        self,
        req: Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: Message,
        newurl: str,
    ) -> Request | None:
        raise HTTPError(
            req.full_url,
            code,
            "Redirects from the local model endpoint are not allowed",
            headers,
            fp,
        )


def _create_loopback_opener() -> OpenerDirector:
    """Return an opener without proxies and without redirect handling.

    The loopback check on the configured URL is meaningful only if the
    request cannot be forwarded elsewhere by a proxy or by a redirect.
    """
    return build_opener(
        ProxyHandler({}),
        _RejectRedirects(),
    )


_LOOPBACK_OPENER = _create_loopback_opener()


def open_loopback_endpoint(
    request: Request,
    timeout: float,
) -> HTTPResponse:
    """Send one request to the validated loopback endpoint."""
    response = _LOOPBACK_OPENER.open(  # nosec B310 - validated loopback URL
        request,
        timeout=timeout,
    )

    if not isinstance(response, HTTPResponse):
        raise ModelProviderConnectionError(
            "Unexpected response type from the local model endpoint"
        )

    return response


def post_chat_completion(
    configuration: "QwenClientConfiguration",
    request_body: dict[str, object],
) -> tuple[bytes, int]:
    """POST one chat completion to the loopback endpoint.

    Returns the raw response body and the duration in milliseconds.
    Transport failures become the provider errors shared by both clients.
    """
    encoded_body = json.dumps(
        request_body,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")

    request = Request(
        url=_chat_completions_url(configuration.base_url),
        data=encoded_body,
        method="POST",
        headers={
            "Authorization": f"Bearer {configuration.api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )

    started_at = time.perf_counter()

    try:
        with open_loopback_endpoint(
            request,
            timeout=configuration.timeout_seconds,
        ) as response:
            raw_response = response.read(MAX_RESPONSE_BYTES + 1)
    except HTTPError as exc:
        raise ModelProviderResponseError(
            f"Model endpoint returned HTTP {exc.code}"
        ) from exc
    except TimeoutError as exc:
        raise ModelProviderTimeoutError(
            "Model request exceeded its timeout"
        ) from exc
    except URLError as exc:
        if isinstance(exc.reason, TimeoutError):
            raise ModelProviderTimeoutError(
                "Model request exceeded its timeout"
            ) from exc

        raise ModelProviderConnectionError(
            "Local model endpoint is unavailable"
        ) from exc
    except OSError as exc:
        raise ModelProviderConnectionError(
            "Local model endpoint is unavailable"
        ) from exc

    duration_ms = round((time.perf_counter() - started_at) * 1000)

    if len(raw_response) > MAX_RESPONSE_BYTES:
        raise ModelProviderResponseError(
            "Model response exceeds the maximum allowed size"
        )

    return raw_response, duration_ms


class QwenOpenAICompatibleProvider:
    """Minimal provider for OpenAI-compatible chat completions."""

    def __init__(
        self,
        configuration: QwenClientConfiguration,
    ) -> None:
        self._configuration = _validate_configuration(
            configuration
        )

    def complete(
        self,
        messages: tuple[ModelMessage, ...],
    ) -> ModelResponse:
        """Request one non-streaming completion without tool calling."""
        validated_messages = _validate_messages(messages)
        request_body = {
            "model": self._configuration.model,
            "messages": [
                {
                    "role": message.role,
                    "content": message.content,
                }
                for message in validated_messages
            ],
            "temperature": self._configuration.temperature,
            "max_tokens": (
                self._configuration.max_output_tokens
            ),
            "stream": False,
        }

        raw_response, duration_ms = post_chat_completion(
            self._configuration,
            request_body,
        )

        return _parse_chat_completion_response(
            raw_response=raw_response,
            duration_ms=duration_ms,
        )


def _validate_configuration(
    configuration: QwenClientConfiguration,
) -> QwenClientConfiguration:
    """Validate local provider configuration."""
    parsed_url = urlparse(configuration.base_url)

    if parsed_url.scheme not in {"http", "https"}:
        raise ValueError(
            "Model base URL must use HTTP or HTTPS"
        )

    if not parsed_url.hostname:
        raise ValueError(
            "Model base URL must include a hostname"
        )

    # The API key travels only in the Authorization header: credentials
    # in the URL would leak through every repr, log or traceback.
    if parsed_url.username is not None or parsed_url.password is not None:
        raise ValueError(
            "Model base URL must not contain a user name or password"
        )

    if parsed_url.query or parsed_url.fragment or parsed_url.params:
        raise ValueError(
            "Model base URL must not contain a query, parameters or fragment"
        )

    if parsed_url.hostname not in {
        "localhost",
        "127.0.0.1",
        "::1",
    }:
        raise ValueError(
            "Model endpoint must use a loopback hostname"
        )

    if not configuration.api_key:
        raise ValueError(
            "Model API key cannot be blank"
        )

    if not configuration.model.strip():
        raise ValueError(
            "Model ID cannot be blank"
        )

    if configuration.timeout_seconds <= 0:
        raise ValueError(
            "Model timeout must be positive"
        )

    if not 1 <= configuration.max_output_tokens <= 4096:
        raise ValueError(
            "Maximum output tokens must be between 1 and 4096"
        )

    if not 0.0 <= configuration.temperature <= 2.0:
        raise ValueError(
            "Temperature must be between 0 and 2"
        )

    return configuration


def _validate_messages(
    messages: tuple[ModelMessage, ...],
) -> tuple[ModelMessage, ...]:
    """Validate provider-independent chat messages."""
    if not messages:
        raise ModelProviderError(
            "At least one model message is required"
        )

    if len(messages) > MAX_MESSAGES:
        raise ModelProviderError(
            "Too many model messages"
        )

    total_characters = 0

    for message in messages:
        if message.role not in {
            "system",
            "user",
            "assistant",
        }:
            raise ModelProviderError(
                "Message role must be system, user, or assistant"
            )

        if not message.content:
            raise ModelProviderError(
                "Model message content cannot be empty"
            )

        total_characters += len(message.content)

    if total_characters > MAX_MESSAGE_CHARACTERS:
        raise ModelProviderError(
            "Model messages exceed the maximum context size"
        )

    return messages


def _chat_completions_url(base_url: str) -> str:
    """Return the OpenAI-compatible chat-completions URL."""
    normalized_base_url = base_url.rstrip("/")

    if normalized_base_url.endswith("/v1"):
        return f"{normalized_base_url}/chat/completions"

    return f"{normalized_base_url}/v1/chat/completions"


def _parse_chat_completion_response(
    raw_response: bytes,
    duration_ms: int,
) -> ModelResponse:
    """Parse one strict OpenAI-compatible response."""
    try:
        payload = json.loads(
            raw_response.decode("utf-8")
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ModelProviderResponseError(
            "Model endpoint returned invalid JSON"
        ) from exc

    if not isinstance(payload, dict):
        raise ModelProviderResponseError(
            "Model response must be a JSON object"
        )

    model = payload.get("model")
    choices = payload.get("choices")
    usage = payload.get("usage")

    if not isinstance(model, str) or not model:
        raise ModelProviderResponseError(
            "Model response has no valid model ID"
        )

    if not isinstance(choices, list) or len(choices) != 1:
        raise ModelProviderResponseError(
            "Model response must contain exactly one choice"
        )

    choice = choices[0]

    if not isinstance(choice, dict):
        raise ModelProviderResponseError(
            "Model choice must be an object"
        )

    message = choice.get("message")

    if not isinstance(message, dict):
        raise ModelProviderResponseError(
            "Model choice has no valid message"
        )

    content = message.get("content")

    if not isinstance(content, str) or not content:
        raise ModelProviderResponseError(
            "Model response content cannot be empty"
        )

    finish_reason = choice.get("finish_reason")

    if (
        finish_reason is not None
        and not isinstance(finish_reason, str)
    ):
        raise ModelProviderResponseError(
            "Model finish reason must be text or null"
        )

    parsed_usage = parse_usage(usage)

    return ModelResponse(
        provider=PROVIDER_NAME,
        model=model,
        content=content,
        usage=parsed_usage,
        duration_ms=duration_ms,
        finish_reason=finish_reason,
    )


def parse_usage(
    raw_usage: object,
    error: type[Exception] = ModelProviderResponseError,
) -> ModelUsage:
    """Parse mandatory OpenAI-compatible token usage."""
    if not isinstance(raw_usage, dict):
        raise error(
            "Model response has no valid token usage"
        )

    raw_input_tokens = raw_usage.get("prompt_tokens")
    raw_output_tokens = raw_usage.get("completion_tokens")
    raw_total_tokens = raw_usage.get("total_tokens")

    if (
        not isinstance(raw_input_tokens, int)
        or isinstance(raw_input_tokens, bool)
        or raw_input_tokens < 0
    ):
        raise error(
            "Model input token usage is invalid"
        )

    if (
        not isinstance(raw_output_tokens, int)
        or isinstance(raw_output_tokens, bool)
        or raw_output_tokens < 0
    ):
        raise error(
            "Model output token usage is invalid"
        )

    if (
        not isinstance(raw_total_tokens, int)
        or isinstance(raw_total_tokens, bool)
        or raw_total_tokens < 0
    ):
        raise error(
            "Model total token usage is invalid"
        )

    if (
        raw_total_tokens
        != raw_input_tokens + raw_output_tokens
    ):
        raise error(
            "Model total token usage is inconsistent"
        )

    return ModelUsage(
        input_tokens=raw_input_tokens,
        output_tokens=raw_output_tokens,
        total_tokens=raw_total_tokens,
    )
