"""Container hardening declared in compose.yaml (final review, V10)."""

from pathlib import Path
from typing import Any

import pytest

# PyYAML is installed with bandit (dev dependencies); it ships no stubs.
import yaml  # type: ignore[import-untyped]

COMPOSE_PATH = Path(__file__).resolve().parents[2] / "compose.yaml"

# The Docker image copies only src and tests: there the file is absent.
pytestmark = pytest.mark.skipif(
    not COMPOSE_PATH.exists(),
    reason="compose.yaml is not part of the container image",
)


def load_services() -> dict[str, Any]:
    """Return the resolved service definitions."""
    document = yaml.safe_load(COMPOSE_PATH.read_text(encoding="utf-8"))
    services = document["services"]
    assert isinstance(services, dict)
    return services


@pytest.mark.parametrize(
    "service",
    ["agent", "approve", "seed", "mcp-read", "mcp-plan", "mcp-apply"],
)
def test_service_drops_capabilities_and_privileges(service: str) -> None:
    definition = load_services()[service]

    assert definition["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in definition["security_opt"]


def test_mcp_servers_have_no_network() -> None:
    services = load_services()

    for service in ("mcp-read", "mcp-plan", "mcp-apply"):
        assert services[service]["network_mode"] == "none"


def test_only_read_server_mounts_database_read_only() -> None:
    services = load_services()

    assert services["mcp-read"]["volumes"] == ["ioc-data:/data:ro"]
    assert services["mcp-plan"]["volumes"] == ["ioc-data:/data"]
