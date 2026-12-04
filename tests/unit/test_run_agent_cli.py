from pathlib import Path

import pytest

from secure_ioc_agent.checks import validate_database_path
from secure_ioc_agent.cli.run_agent import (
    DEFAULT_SYSTEM_PROMPT,
    ENV_API_KEY,
    ENV_BASE_URL,
    ENV_MODEL,
    _load_model_configuration,
    _validate_audit_path,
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
        validate_database_path(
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
    database_path = validate_database_path(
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
    assert "riservato" in capsys.readouterr().err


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


def _audit_line(run_id: str) -> str:
    return (
        '{"event":"RUN_STARTED","run_id":"' + run_id + '","step":0,'
        '"timestamp":"2026-11-16T17:00:00+00:00","details":{}}\n'
    )


def test_new_run_id_is_accepted(tmp_path: Path) -> None:
    from secure_ioc_agent.cli.run_agent import require_new_run_id

    audit_path = tmp_path / "agent.jsonl"
    require_new_run_id(audit_path, "RUN-0001")

    audit_path.write_text(_audit_line("RUN-0002"), encoding="utf-8")
    require_new_run_id(audit_path, "RUN-0001")


def test_run_id_already_in_the_audit_file_is_refused(tmp_path: Path) -> None:
    from secure_ioc_agent.cli.run_agent import require_new_run_id

    audit_path = tmp_path / "agent.jsonl"
    audit_path.write_text(_audit_line("RUN-0001"), encoding="utf-8")

    with pytest.raises(ValueError, match="contiene già il run ID RUN-0001"):
        require_new_run_id(audit_path, "RUN-0001")


def test_audit_file_that_cannot_be_checked_is_refused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from secure_ioc_agent.cli.run_agent import require_new_run_id
    from secure_ioc_agent.web import audit_reader

    monkeypatch.setattr(audit_reader, "MAX_LOG_FILE_BYTES", 32)
    audit_path = tmp_path / "agent.jsonl"
    audit_path.write_text(_audit_line("RUN-0002"), encoding="utf-8")

    with pytest.raises(ValueError, match="Impossibile verificare"):
        require_new_run_id(audit_path, "RUN-0001")


def test_main_refuses_a_repeated_run_id_before_anything_else(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from secure_ioc_agent.cli.run_agent import main

    audit_path = tmp_path / "agent.jsonl"
    audit_path.write_text(_audit_line("RUN-0001"), encoding="utf-8")
    before = audit_path.read_bytes()
    database_path = tmp_path / "ioc.db"

    for name in (ENV_API_KEY, ENV_BASE_URL, ENV_MODEL):
        monkeypatch.delenv(name, raising=False)

    monkeypatch.setattr(
        "sys.argv",
        [
            "run_agent",
            "--database", str(database_path),
            "--audit-log", str(audit_path),
            "--run-id", "RUN-0001",
            "--request", "r",
        ],
    )

    with pytest.raises(SystemExit) as raised:
        main()

    assert raised.value.code == 1
    assert "contiene già il run ID RUN-0001" in capsys.readouterr().err
    assert audit_path.read_bytes() == before
    assert not database_path.exists()


def test_system_prompt_leaves_the_plan_id_to_the_server() -> None:
    assert "never pass a plan_id to create_decision_plan" in DEFAULT_SYSTEM_PROMPT
    assert "plan_id returned in its result" in DEFAULT_SYSTEM_PROMPT


def test_system_prompt_avoids_a_redundant_security_list_read() -> None:
    assert (
        "when you call it, do not call get_customer_security_lists"
        in DEFAULT_SYSTEM_PROMPT
    )
