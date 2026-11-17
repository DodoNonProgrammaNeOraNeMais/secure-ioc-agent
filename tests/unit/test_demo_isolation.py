"""The demonstration simulator stays outside the system."""

import argparse
import ast
import json
import pkgutil
import subprocess
import sys
from pathlib import Path

import pytest

import secure_ioc_agent
from secure_ioc_agent.audit.console_audit import (
    RESERVED_RUN_IDS,
    SIMULATOR_CONSOLE_RUN_ID,
)
from secure_ioc_agent.cli.run_agent import agent_run_id

PACKAGE_ROOT = Path(secure_ioc_agent.__file__).parent
SYSTEM_PACKAGES = ("harness", "mcp_server", "providers")


def _system_modules() -> list[str]:
    modules = ["secure_ioc_agent.cli.run_agent"]

    for package in SYSTEM_PACKAGES:
        modules.append(f"secure_ioc_agent.{package}")
        modules.extend(
            f"secure_ioc_agent.{package}.{info.name}"
            for info in pkgutil.iter_modules([str(PACKAGE_ROOT / package)])
        )

    return modules


def test_system_modules_do_not_load_demo_even_indirectly() -> None:
    """Import every system module in a fresh interpreter, then look."""
    script = (
        "import importlib, json, sys\n"
        f"for name in {_system_modules()!r}:\n"
        "    importlib.import_module(name)\n"
        "print(json.dumps(sorted(m for m in sys.modules "
        "if m == 'secure_ioc_agent.demo' "
        "or m.startswith('secure_ioc_agent.demo.'))))\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )

    assert json.loads(completed.stdout.strip().splitlines()[-1]) == []


def test_system_sources_never_name_the_demo_package() -> None:
    """Static check too: no import of demo, even inside a function."""
    sources = [PACKAGE_ROOT / "cli" / "run_agent.py"]

    for package in SYSTEM_PACKAGES:
        sources.extend((PACKAGE_ROOT / package).rglob("*.py"))

    offenders: list[str] = []

    for source in sources:
        tree = ast.parse(source.read_text(encoding="utf-8"))

        for node in ast.walk(tree):
            names: list[str] = []

            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
                names.extend(
                    f"{node.module}.{alias.name}" for alias in node.names
                )

            if any(
                name == "secure_ioc_agent.demo"
                or name.startswith("secure_ioc_agent.demo.")
                for name in names
            ):
                offenders.append(str(source))

    assert offenders == []


def test_simulator_run_id_is_reserved_and_refused_by_run_agent() -> None:
    assert SIMULATOR_CONSOLE_RUN_ID in RESERVED_RUN_IDS

    for value in (SIMULATOR_CONSOLE_RUN_ID, "console-simulator "):
        with pytest.raises(argparse.ArgumentTypeError):
            agent_run_id(value)
