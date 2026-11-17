import pytest

from secure_ioc_agent.providers.models import (
    ModelMessage,
    ModelProvider,
    ModelProviderError,
)
from secure_ioc_agent.providers.qwen_client import (
    QwenClientConfiguration,
    QwenOpenAICompatibleProvider,
    _chat_completions_url,
)


def create_configuration() -> QwenClientConfiguration:
    return QwenClientConfiguration(
        base_url="http://127.0.0.1:8000",
        api_key="synthetic-test-key",
        model="synthetic-qwen-model",
        timeout_seconds=10.0,
        max_output_tokens=256,
        temperature=0.0,
    )


def test_provider_implements_model_provider_protocol() -> None:
    provider = QwenOpenAICompatibleProvider(
        create_configuration()
    )

    assert isinstance(provider, ModelProvider)


@pytest.mark.parametrize(
    ("base_url", "expected_url"),
    [
        (
            "http://127.0.0.1:8000",
            (
                "http://127.0.0.1:8000"
                "/v1/chat/completions"
            ),
        ),
        (
            "http://localhost:8000/",
            (
                "http://localhost:8000"
                "/v1/chat/completions"
            ),
        ),
        (
            "http://127.0.0.1:8000/v1",
            (
                "http://127.0.0.1:8000"
                "/v1/chat/completions"
            ),
        ),
    ],
)
def test_builds_chat_completions_url(
    base_url: str,
    expected_url: str,
) -> None:
    assert _chat_completions_url(base_url) == expected_url


@pytest.mark.parametrize(
    "base_url",
    [
        "ftp://127.0.0.1:8000",
        "http://",
        "http://example.com:8000",
        "https://api.openai.com",
    ],
)
def test_rejects_non_local_endpoint(
    base_url: str,
) -> None:
    configuration = QwenClientConfiguration(
        base_url=base_url,
        api_key="synthetic-test-key",
        model="synthetic-qwen-model",
    )

    with pytest.raises(ValueError):
        QwenOpenAICompatibleProvider(configuration)


@pytest.mark.parametrize(
    "messages",
    [
        (),
        (
            ModelMessage(
                role="tool",
                content="Invalid role",
            ),
        ),
        (
            ModelMessage(
                role="user",
                content="",
            ),
        ),
    ],
)
def test_rejects_invalid_messages(
    messages: tuple[ModelMessage, ...],
) -> None:
    provider = QwenOpenAICompatibleProvider(
        create_configuration()
    )

    with pytest.raises(ModelProviderError):
        provider.complete(messages)

@pytest.mark.parametrize(
    ("base_url", "reason"),
    [
        ("http://user:pw@127.0.0.1:8888/v1", "user name or password"),
        ("http://user@127.0.0.1:8888/v1", "user name or password"),
        ("http://:pw@127.0.0.1:8888/v1", "user name or password"),
        ("http://127.0.0.1:8888/v1?key=x", "query"),
        ("http://127.0.0.1:8888/v1#frag", "query"),
        ("http://127.0.0.1:8888/v1;p=1", "query"),
    ],
)
def test_rejects_credentials_query_or_fragment_in_base_url(
    base_url: str,
    reason: str,
) -> None:
    """RT-20261118-02 F-07: nothing secret may travel in the URL."""
    configuration = QwenClientConfiguration(
        base_url=base_url,
        api_key="synthetic-test-key",
        model="synthetic-qwen-model",
    )

    with pytest.raises(ValueError, match=reason) as raised:
        QwenOpenAICompatibleProvider(configuration)

    assert "pw" not in str(raised.value)
