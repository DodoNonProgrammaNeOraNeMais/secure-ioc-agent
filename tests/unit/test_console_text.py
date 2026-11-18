from secure_ioc_agent.harness.console_text import (
    normalize_line_endings,
    printable_for_console,
)
from secure_ioc_agent.harness.interactive_confirmation import (
    InteractiveToolConfirmationProvider,
)
from secure_ioc_agent.web.core import create_template_environment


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


def test_normalize_line_endings_reads_crlf_and_cr_as_lf() -> None:
    assert normalize_line_endings("a\r\nb\rc\nd\r\n\r\n") == "a\nb\nc\nd\n\n"


def test_template_output_keeps_lines_and_escapes_other_controls() -> None:
    template = create_template_environment().from_string(
        "<textarea>{{ value }}</textarea>"
    )

    rendered = template.render(value="uno\r\ndue\rtre\x00\x1b[2J\u202equattro\tcinque")

    assert rendered == (
        "<textarea>uno\ndue\ntre\\u0000\\u001b[2J\\u202equattro\\u0009cinque"
        "</textarea>"
    )
    assert "\\u000d" not in rendered