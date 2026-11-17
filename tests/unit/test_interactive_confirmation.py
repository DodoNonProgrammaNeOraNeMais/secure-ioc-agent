import pytest

from secure_ioc_agent.harness.interactive_confirmation import (
    InteractiveToolConfirmationProvider,
)


@pytest.mark.parametrize(
    ("decision", "expected"),
    [
        ("APPROVA", True),
        ("NEGA", False),
        ("approva", False),
        ("APPROVA ", False),
        (" APPROVA", False),
        ("", False),
        ("SI", False),
    ],
)
def test_requires_exact_approval(
    decision: str,
    expected: bool,
) -> None:
    output_lines: list[str] = []
    provider = InteractiveToolConfirmationProvider(
        input_function=lambda _: decision,
        output_function=output_lines.append,
    )

    result = provider.confirm(
        tool_name="create_decision_plan",
        arguments={
            "message_id": "MSG-0001",
        },
    )

    assert result is expected
    assert any(
        "create_decision_plan" in line
        for line in output_lines
    )
    assert any(
        "MSG-0001" in line
        for line in output_lines
    )


def test_eof_denies_execution() -> None:
    def raise_eof(_: str) -> str:
        raise EOFError

    provider = InteractiveToolConfirmationProvider(
        input_function=raise_eof,
        output_function=lambda _: None,
    )

    assert (
        provider.confirm(
            tool_name="apply_approved_decision_plan",
            arguments={
                "plan_id": "PLAN-0001",
            },
        )
        is False
    )