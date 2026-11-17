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

# Output budget and exit codes (final review, V3)


def test_default_max_output_tokens_is_1024(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from secure_ioc_agent.cli.run_agent import parse_arguments

    monkeypatch.setattr(
        "sys.argv",
        [
            "run_agent",
            "--database", "x.db",
            "--audit-log", "x.jsonl",
            "--run-id", "RUN-1",
            "--request", "r",
        ],
    )

    arguments = parse_arguments()

    assert arguments.max_output_tokens == 1024
    assert arguments.max_total_tokens == 64_000


@pytest.mark.parametrize(
    "run_id",
    [
        "CONSOLE-OPERATOR",
        "CONSOLE-ANALYST",
        "CLI-APPROVE-PLAN",
        "console-operator",
        "Console-Analyst",
    ],
)
def test_run_ids_reserved_to_consoles_and_cli_are_refused(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    run_id: str,
) -> None:
    from secure_ioc_agent.cli.run_agent import parse_arguments

    monkeypatch.setattr(
        "sys.argv",
        [
            "run_agent",
            "--database", "x.db",
            "--audit-log", "x.jsonl",
            "--run-id", run_id,
            "--request", "r",
        ],
    )

    with pytest.raises(SystemExit) as raised:
        parse_arguments()

    assert raised.value.code == 2
    assert "reserved" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("reason", "expected"),
    [
        ("COMPLETED", 0),
        ("OUTPUT_TRUNCATED", 2),
        ("MAX_TOKENS_REACHED", 2),
        ("MAX_ITERATIONS_REACHED", 2),
        ("MAX_TOOL_CALLS_REACHED", 2),
        ("PROVIDER_ERROR", 1),
        ("AUDIT_ERROR", 1),
    ],
)
def test_exit_code_for_stop_reason(reason: str, expected: int) -> None:
    from secure_ioc_agent.cli.run_agent import exit_code_for
    from secure_ioc_agent.harness.tool_agent_loop import (
        ToolAgentStopReason,
    )

    assert exit_code_for(ToolAgentStopReason(reason)) == expected
