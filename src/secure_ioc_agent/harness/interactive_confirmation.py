"""Exact interactive confirmation for write-capable tools."""

import json
from collections.abc import Callable, Sequence

from secure_ioc_agent.audit.models import JsonValue
from secure_ioc_agent.harness.console_text import printable_for_console


class InteractiveToolConfirmationProvider:
    """Ask the human operator before one write-capable tool call."""

    def __init__(
        self,
        input_function: Callable[[str], str] = input,
        output_function: Callable[[str], None] = print,
        context_provider: (
            Callable[[str, dict[str, JsonValue]], Sequence[str]] | None
        ) = None,
    ) -> None:
        self._input_function = input_function
        self._output_function = output_function
        self._context_provider = context_provider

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
        self._output_function(
            printable_for_console(canonical_arguments)
        )

        if self._context_provider is not None:
            for line in self._context_provider(tool_name, arguments):
                self._output_function(printable_for_console(line))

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