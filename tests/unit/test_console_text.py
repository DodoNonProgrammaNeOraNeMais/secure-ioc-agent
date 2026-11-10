from secure_ioc_agent.harness.console_text import printable_for_console
from secure_ioc_agent.harness.interactive_confirmation import (
    InteractiveToolConfirmationProvider,
)


def test_escapes_terminal_and_bidirectional_characters() -> None:
    rendered = printable_for_console("ok\x1b[2J\u202efine\nriga due")

    assert rendered == "ok\\u001b[2J\\u202efine\nriga due"


def test_confirmation_shows_context_lines_safely() -> None:
    printed: list[str] = []

    provider = InteractiveToolConfirmationProvider(
        input_function=lambda _prompt: "NEGA",
        output_function=printed.append,
        context_provider=lambda _name, _arguments: (
            "- ADD_TO_BLOCKLIST IPV4 203.0.113.18\x1b[2J",
        ),
    )

    approved = provider.confirm(
        "apply_approved_decision_plan",
        {"plan_id": "PLAN-0001"},
    )

    assert approved is False
    assert "- ADD_TO_BLOCKLIST IPV4 203.0.113.18\\u001b[2J" in printed
