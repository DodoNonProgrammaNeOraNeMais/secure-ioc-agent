import pytest

from secure_ioc_agent.audit.models import JsonValue
from secure_ioc_agent.harness.routing_mcp_executor import (
    RoutingMcpToolExecutor,
    require_matching_inventory,
)
from secure_ioc_agent.harness.tool_dispatcher import ToolExecutionResult


class RecordingExecutor:
    """Fake executor that records the tools it receives."""

    def __init__(self, label: str) -> None:
        self.label = label
        self.calls: list[str] = []

    def execute(
        self,
        tool_name: str,
        arguments: dict[str, JsonValue],
    ) -> ToolExecutionResult:
        del arguments
        self.calls.append(tool_name)
        return ToolExecutionResult(
            success=True,
            content=self.label,
            structured_content=None,
            duration_ms=1,
        )


def test_routes_each_tool_to_its_owner() -> None:
    read = RecordingExecutor("read")
    apply = RecordingExecutor("apply")
    executor = RoutingMcpToolExecutor(
        {
            "get_validation_request": read,
            "apply_approved_decision_plan": apply,
        }
    )

    first = executor.execute("get_validation_request", {})
    second = executor.execute("apply_approved_decision_plan", {})

    assert first.content == "read"
    assert second.content == "apply"
    assert read.calls == ["get_validation_request"]
    assert apply.calls == ["apply_approved_decision_plan"]


def test_unrouted_tool_is_rejected_without_execution() -> None:
    read = RecordingExecutor("read")
    executor = RoutingMcpToolExecutor({"get_validation_request": read})

    result = executor.execute("execute_sql", {})

    assert result.success is False
    assert result.error_type == "ToolNotRoutedError"
    assert read.calls == []


def test_rejects_empty_routes() -> None:
    with pytest.raises(ValueError):
        RoutingMcpToolExecutor({})


def test_rejects_blank_route_name() -> None:
    with pytest.raises(ValueError):
        RoutingMcpToolExecutor({" tool": RecordingExecutor("x")})


def test_inventory_mismatch_is_detected() -> None:
    with pytest.raises(ValueError, match="not routed"):
        require_matching_inventory(
            inventory_names=("a", "b"),
            routed_names=("a",),
        )

    require_matching_inventory(
        inventory_names=("a", "b"),
        routed_names=("b", "a"),
    )
