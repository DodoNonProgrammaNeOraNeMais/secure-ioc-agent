import asyncio
from pathlib import Path
from typing import Any

from secure_ioc_agent.backend.database import (
    create_session_factory,
    create_sqlite_engine,
)
from secure_ioc_agent.backend.schema import create_database_schema
from secure_ioc_agent.harness.tool_inventory import (
    create_secure_ioc_tool_definitions,
)
from secure_ioc_agent.mcp_server.segregated_servers import (
    create_segregated_servers,
)


def test_inventory_contains_exactly_seven_tools() -> None:
    definitions = create_secure_ioc_tool_definitions()

    assert tuple(
        definition.name
        for definition in definitions
    ) == (
        "get_validation_request",
        "validate_message_sender",
        "get_customer_security_lists",
        "correlate_message_indicators",
        "validate_indicator_decisions",
        "create_decision_plan",
        "apply_approved_decision_plan",
    )


def test_only_write_tools_require_confirmation() -> None:
    confirmation_policy = {
        definition.name: (
            definition.requires_confirmation
        )
        for definition in (
            create_secure_ioc_tool_definitions()
        )
    }

    assert confirmation_policy == {
        "get_validation_request": False,
        "validate_message_sender": False,
        "get_customer_security_lists": False,
        "correlate_message_indicators": False,
        "validate_indicator_decisions": False,
        "create_decision_plan": True,
        "apply_approved_decision_plan": True,
    }


def test_all_tool_schemas_forbid_extra_properties() -> None:
    definitions = create_secure_ioc_tool_definitions()

    for definition in definitions:
        assert definition.input_schema["type"] == "object"
        assert (
            definition.input_schema[
                "additionalProperties"
            ]
            is False
        )

def test_no_tool_accepts_business_timestamps_from_the_model() -> None:
    timestamp_arguments = {
        "at_time",
        "created_at",
        "applied_at",
        "received_at",
    }

    for definition in create_secure_ioc_tool_definitions():
        properties = definition.input_schema["properties"]

        assert isinstance(properties, dict)
        assert timestamp_arguments.isdisjoint(properties)


def test_plan_creation_does_not_take_a_plan_id_from_the_model() -> None:
    definitions = {
        definition.name: definition
        for definition in create_secure_ioc_tool_definitions()
    }
    create_plan = definitions["create_decision_plan"]
    properties = create_plan.input_schema["properties"]
    required = create_plan.input_schema["required"]

    assert isinstance(properties, dict)
    assert isinstance(required, list)
    assert "plan_id" not in properties
    assert "plan_id" not in required
    assert "server assigns the plan ID" in create_plan.description


def test_model_schemas_match_the_arguments_accepted_by_the_servers(
    tmp_path: Path,
) -> None:
    database_path = tmp_path / "inventory.db"
    engine = create_sqlite_engine(
        f"sqlite+pysqlite:///{database_path.as_posix()}"
    )
    create_database_schema(engine)
    routes = create_segregated_servers(
        create_session_factory(engine)
    ).tool_routes()

    async def published_schemas() -> dict[str, dict[str, Any]]:
        schemas: dict[str, dict[str, Any]] = {}

        for server in set(routes.values()):
            for tool in await server.list_tools():
                schemas[tool.name] = tool.input_schema

        return schemas

    server_schemas = asyncio.run(published_schemas())

    for definition in create_secure_ioc_tool_definitions():
        server_schema = server_schemas[definition.name]
        model_properties = definition.input_schema["properties"]

        model_required = definition.input_schema["required"]

        assert isinstance(model_properties, dict)
        assert isinstance(model_required, list)
        assert set(model_properties) == set(server_schema["properties"])
        assert set(server_schema.get("required", [])) == {
            str(name) for name in model_required
        }

    engine.dispose()
