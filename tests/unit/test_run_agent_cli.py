from pathlib import Path

import pytest

from secure_ioc_agent.cli.run_agent import (
    ENV_API_KEY,
    ENV_BASE_URL,
    ENV_MODEL,
    _load_model_configuration,
    _validate_audit_path,
    _validate_database_path,
)


def test_loads_model_configuration_from_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        ENV_BASE_URL,
        "http://127.0.0.1:8000",
    )
    monkeypatch.setenv(
        ENV_API_KEY,
        "synthetic-test-key",
    )
    monkeypatch.setenv(
        ENV_MODEL,
        "synthetic-qwen-model",
    )

    configuration = _load_model_configuration(
        timeout_seconds=30.0,
        max_output_tokens=256,
    )

    assert configuration.base_url == (
        "http://127.0.0.1:8000"
    )
    assert configuration.api_key == (
        "synthetic-test-key"
    )
    assert configuration.model == (
        "synthetic-qwen-model"
    )
    assert configuration.timeout_seconds == 30.0
    assert configuration.max_output_tokens == 256
    assert configuration.temperature == 0.0


def test_rejects_missing_api_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        ENV_BASE_URL,
        "http://127.0.0.1:8000",
    )
    monkeypatch.delenv(
        ENV_API_KEY,
        raising=False,
    )
    monkeypatch.setenv(
        ENV_MODEL,
        "synthetic-qwen-model",
    )

    with pytest.raises(
        ValueError,
        match=ENV_API_KEY,
    ):
        _load_model_configuration(
            timeout_seconds=30.0,
            max_output_tokens=256,
        )


@pytest.mark.parametrize(
    "name",
    [
        "database.txt",
        "database.exe",
        "database",
    ],
)
def test_rejects_invalid_database_extension(
    tmp_path: Path,
    name: str,
) -> None:
    with pytest.raises(ValueError):
        _validate_database_path(
            str(tmp_path / name)
        )


@pytest.mark.parametrize(
    "name",
    [
        "audit.txt",
        "audit.log",
        "audit.json",
    ],
)
def test_rejects_invalid_audit_extension(
    tmp_path: Path,
    name: str,
) -> None:
    with pytest.raises(ValueError):
        _validate_audit_path(
            str(tmp_path / name)
        )


def test_accepts_supported_local_paths(
    tmp_path: Path,
) -> None:
    database_path = _validate_database_path(
        str(tmp_path / "database.db")
    )
    audit_path = _validate_audit_path(
        str(tmp_path / "audit.jsonl")
    )

    assert database_path.suffix == ".db"
    assert audit_path.suffix == ".jsonl"