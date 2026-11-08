"""Exact interactive confirmation for write-capable tools."""

import json
from collections.abc import Callable

from secure_ioc_agent.audit.models import JsonValue


class InteractiveToolConfirmationProvider:
    """Ask the human operator before one write-capable tool call."""

    def __init__(
        self,
        input_function: Callable[[str], str] = input,
        output_function: Callable[[str], None] = print,
    ) -> None:
        self._input_function = input_function
        self._output_function = output_function

    def confirm(
        self,
        tool_name: str,
        arguments: dict[str, JsonValue],
    ) -> bool:
        """Approve only the exact human input APPROVA."""
        canonical_arguments = json.dumps(
            arguments,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )

        self._output_function("")
        self._output_function(
            "=== CONFERMA TOOL CON EFFETTI SUI DATI ==="
        )
        self._output_function(
            f"Tool: {tool_name}"
        )
        self._output_function("Parametri:")
        self._output_function(canonical_arguments)
        self._output_function("")
        self._output_function(
            "APPROVA consente l'esecuzione del tool."
        )
        self._output_function(
            "NEGA impedisce l'esecuzione del tool."
        )

        try:
            decision = self._input_function(
                "Digitare esattamente APPROVA oppure NEGA: "
            )
        except EOFError:
            return False

        return decision == "APPROVA"