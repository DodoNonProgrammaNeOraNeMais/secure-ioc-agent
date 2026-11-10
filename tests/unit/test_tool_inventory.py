from secure_ioc_agent.harness.tool_inventory import (
    create_secure_ioc_tool_definitions,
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
