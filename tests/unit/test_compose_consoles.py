"""Consoles, gateway and Linux relay declared in the Compose files.

Every service is hardened, the console ports are published on the host
loopback only, no folder of the host is mounted, the key has no value in
the files and the Linux relay opens no TCP port on the host.
"""

from pathlib import Path
from typing import Any

import pytest

# PyYAML is installed with bandit (dev dependencies); it ships no stubs.
import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_PATH = ROOT / "compose.yaml"
LINUX_PATH = ROOT / "compose.linux.yaml"

# The Docker image copies only src and tests: there the files are absent.
pytestmark = pytest.mark.skipif(
    not COMPOSE_PATH.exists() or not LINUX_PATH.exists(),
    reason="Compose files are not part of the container image",
)

CONSOLES = ("analyst", "operator", "simulator")
APPLICATION_SERVICES = (
    "seed",
    "approve",
    "mcp-read",
    "mcp-plan",
    "mcp-apply",
    "setup",
    *CONSOLES,
    "agent",
    "console-agent",
)
KEY = "SECURE_IOC_QWEN_API_KEY"


def load(path: Path) -> dict[str, Any]:
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    return document


def services(path: Path = COMPOSE_PATH) -> dict[str, Any]:
    result = load(path)["services"]
    assert isinstance(result, dict)
    return result


def all_services() -> list[tuple[str, str, dict[str, Any]]]:
    return [
        (path.name, name, definition)
        for path in (COMPOSE_PATH, LINUX_PATH)
        for name, definition in services(path).items()
    ]


@pytest.mark.parametrize("service", [*APPLICATION_SERVICES, "gateway"])
def test_service_drops_capabilities_and_privileges(service: str) -> None:
    definition = services()[service]

    assert definition["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in definition["security_opt"]


def test_no_service_regains_privileges() -> None:
    for file_name, name, definition in all_services():
        assert "privileged" not in definition, (file_name, name)
        assert "cap_add" not in definition, (file_name, name)
        assert definition.get("pid") != "host", (file_name, name)
        assert definition.get("ipc") != "host", (file_name, name)
        assert "devices" not in definition, (file_name, name)


def test_ports_are_published_on_the_host_loopback_only() -> None:
    for file_name, name, definition in all_services():
        for port in definition.get("ports", []):
            assert isinstance(port, str), (file_name, name, port)
            assert port.startswith("127.0.0.1:"), (file_name, name, port)

    assert services()["gateway"]["ports"] == [
        "127.0.0.1:8801:8801",
        "127.0.0.1:8802:8802",
        "127.0.0.1:8803:8803",
    ]
    published = [name for _, name, definition in all_services() if definition.get("ports")]
    assert published == ["gateway"]


def test_only_named_volumes_are_mounted() -> None:
    for path in (COMPOSE_PATH, LINUX_PATH):
        document = load(path)
        declared = set(document.get("volumes", {}))

        for name, definition in document["services"].items():
            for volume in definition.get("volumes", []):
                assert isinstance(volume, str), (path.name, name, volume)
                source = volume.split(":", 1)[0]
                assert source in declared, (path.name, name, volume)


def test_consoles_are_read_only_on_the_gateway_network() -> None:
    for name in CONSOLES:
        definition = services()[name]

        assert definition["read_only"] is True
        assert definition["tmpfs"] == ["/tmp"]
        assert definition["network_mode"] == "service:gateway"
        assert definition["volumes"] == ["ioc-data:/data"]
        assert definition["depends_on"]["gateway"]["restart"] is True
        assert "--host" not in definition["command"]


def test_agents_use_the_gateway_and_the_right_database() -> None:
    defined = services()

    assert "qwen-forwarder" not in defined
    assert defined["agent"]["network_mode"] == "service:gateway"
    assert defined["console-agent"]["network_mode"] == "service:gateway"
    assert defined["agent"]["entrypoint"][-1] == "/data/demo.db"
    assert defined["console-agent"]["entrypoint"][-1] == "/data/console-demo.db"
    assert defined["operator"]["command"][-2:] == ["--agent-command", "docker"]
    assert defined["setup"]["network_mode"] == "none"


def test_gateway_is_unprivileged_and_reaches_the_model_through_the_host() -> None:
    gateway = services()["gateway"]

    assert gateway["user"] == "65534:65534"
    assert gateway["read_only"] is True
    assert gateway["extra_hosts"] == ["host.docker.internal:host-gateway"]
    assert "MODEL_TARGET=TCP:host.docker.internal:8888" in gateway["environment"]
    script = gateway["command"][0]
    assert 'socat "TCP-LISTEN:8888,bind=127.0.0.1,fork,reuseaddr" "$$MODEL_TARGET"' in script
    assert "bind=$$ip" in script
    assert "0.0.0.0" not in script


def test_the_key_never_has_a_value() -> None:
    for file_name, name, definition in all_services():
        environment = definition.get("environment", [])
        assert isinstance(environment, list), (file_name, name)

        for entry in environment:
            if entry.startswith(KEY):
                assert entry == KEY, (file_name, name)

    for name in ("agent", "console-agent", "simulator"):
        assert KEY in services()[name]["environment"]


def test_setup_asks_passwords_in_the_terminal_and_names_the_accounts() -> None:
    setup = services()["setup"]
    script = setup["command"][0]

    assert setup["stdin_open"] is True
    assert setup["tty"] is True
    assert "--password" not in script
    assert script.count("python -m secure_ioc_agent.cli.manage_accounts --auth-database /data/auth.db add") == 2
    assert '--name "' in script
    # The terminal is checked first, then the volume, then anything is written.
    tty_check = script.index("if [ ! -t 0 ]; then")
    volume_check = script.index("if [ -e /data/console-demo.db ] || [ -e /data/auth.db ]")
    assert tty_check < volume_check < script.index("seed_console_demo")


def test_linux_relay_opens_no_tcp_port_on_the_host() -> None:
    linux = load(LINUX_PATH)
    relay = linux["services"]["model-relay"]
    gateway = linux["services"]["gateway"]

    assert relay["network_mode"] == "host"
    assert relay["user"] == "65534:65534"
    assert relay["read_only"] is True
    assert relay["cap_drop"] == ["ALL"]
    assert "ports" not in relay
    listen, target = relay["command"]
    assert listen.startswith("UNIX-LISTEN:/relay/model.sock,")
    assert "perm=0600" in listen
    assert target == "TCP:127.0.0.1:8888"
    assert gateway["environment"] == ["MODEL_TARGET=UNIX-CONNECT:/relay/model.sock"]
    assert linux["volumes"]["model-socket"]["driver_opts"]["type"] == "tmpfs"
    assert "uid=65534" in linux["volumes"]["model-socket"]["driver_opts"]["o"]
    assert set(linux["services"]) == {"model-relay", "gateway"}


def test_no_shell_script_file_is_stored_for_the_containers() -> None:
    assert not list(ROOT.glob("*.sh"))
    assert not list((ROOT / "src").rglob("*.sh"))
