"""Startup settings of one web console."""

from dataclasses import dataclass

from secure_ioc_agent.backend.operator_accounts import ConsoleKind

LOOPBACK_HOST = "127.0.0.1"
DEFAULT_PORTS: dict[ConsoleKind, int] = {
    ConsoleKind.ANALYST: 8801,
    ConsoleKind.OPERATOR: 8802,
    ConsoleKind.SIMULATOR: 8803,
}
# The two consoles share the host 127.0.0.1 and cookies are not separated
# by port: different names keep the two sessions apart.
_COOKIE_NAMES: dict[ConsoleKind, str] = {
    ConsoleKind.ANALYST: "sia_analyst_session",
    ConsoleKind.OPERATOR: "sia_operator_session",
    ConsoleKind.SIMULATOR: "sia_simulator_session",
}


class ConsoleSettingsError(ValueError):
    """Raised when a console would start with unsafe settings."""


@dataclass(frozen=True, slots=True)
class ConsoleSettings:
    """Validated listening address and identity of one console."""

    kind: ConsoleKind
    port: int
    host: str = LOOPBACK_HOST

    def __post_init__(self) -> None:
        if self.host != LOOPBACK_HOST:
            raise ConsoleSettingsError(
                "The console listens only on 127.0.0.1"
            )

        if (
            not isinstance(self.port, int)
            or isinstance(self.port, bool)
            or not 1024 <= self.port <= 65535
        ):
            raise ConsoleSettingsError(
                "Console port must be between 1024 and 65535"
            )

    @property
    def allowed_hosts(self) -> frozenset[str]:
        """Return the only accepted values of the Host header."""
        return frozenset(
            {
                f"{LOOPBACK_HOST}:{self.port}",
                f"localhost:{self.port}",
            }
        )

    @property
    def session_cookie_name(self) -> str:
        """Return the name of the session cookie of this console."""
        return _COOKIE_NAMES[self.kind]

    @property
    def prelogin_cookie_name(self) -> str:
        """Return the name of the cookie that protects the login form."""
        return f"{_COOKIE_NAMES[self.kind]}_prelogin"
