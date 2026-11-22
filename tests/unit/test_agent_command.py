from datetime import UTC, datetime

import pytest

from secure_ioc_agent.cli.run_agent import agent_run_id
from secure_ioc_agent.web.agent_command import (
    AgentCommandStyle,
    build_agent_command,
    powershell_literal,
)
from secure_ioc_agent.web.audit_reader import RUN_ID_PATTERN

DECIDED_AT = datetime(2026, 11, 17, 17, 49, 12, tzinfo=UTC)
HASH = "0" * 56 + "1579912d"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (r"data\ioc.db", r"'data\ioc.db'"),
        ("l'archivio", "'l''archivio'"),
        ("l’archivio", "'l’’archivio'"),
        ("$env:X `n", "'$env:X `n'"),
        ("", "''"),
    ],
)
def test_powershell_literal(value: str, expected: str) -> None:
    assert powershell_literal(value) == expected


def test_command_lines() -> None:
    command = build_agent_command(
        database=r"data\secure-ioc-agent.db",
        log_directory="logs\\",
        plan_id="PLAN-0003",
        approval_id="APR-0123456789ABCDEF",
        payload_hash=HASH,
        decided_at=DECIDED_AT,
    )

    assert command is not None
    assert command.run_id == "AGENT-PLAN-0003-174912"
    assert command.audit_log == r"logs\agent-PLAN-0003-174912.jsonl"
    assert command.lines[0] == "python -m secure_ioc_agent.cli.run_agent `"
    assert all(line.endswith(" `") for line in command.lines[:-1])
    assert command.lines[-1] == (
        '  --request "Applica il piano PLAN-0003 con l\'approval '
        f'APR-0123456789ABCDEF e hash {HASH}"'
    )
    assert agent_run_id(command.run_id) == command.run_id
    assert RUN_ID_PATTERN.fullmatch(command.run_id) is not None


@pytest.mark.parametrize(
    ("plan_id", "approval_id", "payload_hash"),
    [
        ('PLAN"; Remove-Item', "APR-1", HASH),
        ("PLAN-1", "APR-$(calc)", HASH),
        ("PLAN-1", "APR-1", "Z" * 64),
        ("PLAN-1", "APR-1", HASH[:-1]),
    ],
)
def test_unexpected_identifiers_give_no_command(
    plan_id: str,
    approval_id: str,
    payload_hash: str,
) -> None:
    assert (
        build_agent_command(
            database="ioc.db",
            log_directory="logs",
            plan_id=plan_id,
            approval_id=approval_id,
            payload_hash=payload_hash,
            decided_at=DECIDED_AT,
        )
        is None
    )


def test_docker_command_is_one_line_without_database() -> None:
    command = build_agent_command(
        database="/data/console-demo.db",
        log_directory="/data/logs",
        plan_id="PLAN-0003",
        approval_id="APR-0123456789ABCDEF",
        payload_hash=HASH,
        decided_at=DECIDED_AT,
        style=AgentCommandStyle.DOCKER,
    )

    assert command is not None
    assert command.style is AgentCommandStyle.DOCKER
    assert command.audit_log == "/data/logs/agent-PLAN-0003-174912.jsonl"
    assert command.lines == (
        (
            "docker compose run --rm console-agent "
            "--audit-log /data/logs/agent-PLAN-0003-174912.jsonl "
            "--run-id AGENT-PLAN-0003-174912 "
            '--request "Applica il piano PLAN-0003 con l\'approval '
            f'APR-0123456789ABCDEF e hash {HASH}"'
        ),
    )
    # Nothing that PowerShell or bash would expand or continue.
    assert "`" not in command.text
    assert "$" not in command.text
    assert "\\" not in command.text


@pytest.mark.parametrize(
    "log_directory",
    ["/data/logs dir", "/data/l'ogs", "/data/$(id)", r"C:\logs", "/data/`x`"],
)
def test_docker_command_refuses_unsafe_log_directory(log_directory: str) -> None:
    assert (
        build_agent_command(
            database="/data/console-demo.db",
            log_directory=log_directory,
            plan_id="PLAN-0003",
            approval_id="APR-0123456789ABCDEF",
            payload_hash=HASH,
            decided_at=DECIDED_AT,
            style=AgentCommandStyle.DOCKER,
        )
        is None
    )


def test_powershell_command_keeps_posix_log_directory_separator() -> None:
    command = build_agent_command(
        database="/data/console-demo.db",
        log_directory="/data/logs/",
        plan_id="PLAN-0003",
        approval_id="APR-0123456789ABCDEF",
        payload_hash=HASH,
        decided_at=DECIDED_AT,
    )

    assert command is not None
    assert command.style is AgentCommandStyle.POWERSHELL
    assert command.audit_log == "/data/logs/agent-PLAN-0003-174912.jsonl"
    assert "--audit-log '/data/logs/agent-PLAN-0003-174912.jsonl' `" in command.text


@pytest.mark.parametrize(
    ("log_directory", "expected"),
    [
        ("logs", r"logs\agent-PLAN-0003-174912.jsonl"),
        (r"C:\prove\logs\\", r"C:\prove\logs\agent-PLAN-0003-174912.jsonl"),
        (r".\logs", r".\logs\agent-PLAN-0003-174912.jsonl"),
    ],
)
def test_powershell_command_keeps_windows_paths(
    log_directory: str,
    expected: str,
) -> None:
    command = build_agent_command(
        database=r"data\ioc.db",
        log_directory=log_directory,
        plan_id="PLAN-0003",
        approval_id="APR-0123456789ABCDEF",
        payload_hash=HASH,
        decided_at=DECIDED_AT,
    )

    assert command is not None
    assert command.audit_log == expected
