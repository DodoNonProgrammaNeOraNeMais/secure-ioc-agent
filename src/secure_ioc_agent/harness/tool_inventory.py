"""Tool schemas and confirmation policy exposed to the model."""

from secure_ioc_agent.providers.tool_models import (
    ModelToolDefinition,
)


def create_secure_ioc_tool_definitions(
) -> tuple[ModelToolDefinition, ...]:
    """Return the complete controlled Secure IOC tool inventory."""
    return (
        ModelToolDefinition(
            name="get_validation_request",
            description=(
                "Read one validation request and its original "
                "IPv4 and SHA256 indicators."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "request_id": {
                        "type": "string",
                        "minLength": 1,
                    },
                },
                "required": [
                    "request_id",
                ],
                "additionalProperties": False,
            },
            requires_confirmation=False,
        ),
        ModelToolDefinition(
            name="validate_message_sender",
            description=(
                "Validate whether a declared email sender belongs "
                "to the customer and was authorized when the "
                "message was received. This does not verify SPF, "
                "DKIM or DMARC."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "request_id": {
                        "type": "string",
                        "minLength": 1,
                    },
                    "sender": {
                        "type": "string",
                        "minLength": 1,
                    },
                    "received_at": {
                        "type": "string",
                        "minLength": 1,
                    },
                },
                "required": [
                    "request_id",
                    "sender",
                    "received_at",
                ],
                "additionalProperties": False,
            },
            requires_confirmation=False,
        ),
        ModelToolDefinition(
            name="get_customer_security_lists",
            description=(
                "Read active blocklist and exception entries for "
                "one customer at a timezone-aware timestamp."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "customer_id": {
                        "type": "string",
                        "minLength": 1,
                    },
                    "at_time": {
                        "type": "string",
                        "minLength": 1,
                    },
                },
                "required": [
                    "customer_id",
                    "at_time",
                ],
                "additionalProperties": False,
            },
            requires_confirmation=False,
        ),
        ModelToolDefinition(
            name="correlate_message_indicators",
            description=(
                "Compare indicators extracted from a received "
                "message with the original validation request."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "message_id": {
                        "type": "string",
                        "minLength": 1,
                    },
                },
                "required": [
                    "message_id",
                ],
                "additionalProperties": False,
            },
            requires_confirmation=False,
        ),
        ModelToolDefinition(
            name="validate_indicator_decisions",
            description=(
                "Validate candidate BLOCK, EXCEPTION or PENDING "
                "decisions without writing data."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "request_id": {
                        "type": "string",
                        "minLength": 1,
                    },
                    "at_time": {
                        "type": "string",
                        "minLength": 1,
                    },
                    "decisions": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 128,
                        "items": {
                            "type": "object",
                            "properties": {
                                "indicator_type": {
                                    "type": "string",
                                    "enum": [
                                        "IPV4",
                                        "SHA256",
                                    ],
                                },
                                "normalized_value": {
                                    "type": "string",
                                    "minLength": 1,
                                },
                                "action": {
                                    "type": "string",
                                    "enum": [
                                        "BLOCK",
                                        "EXCEPTION",
                                        "PENDING",
                                    ],
                                },
                                "reason": {
                                    "type": [
                                        "string",
                                        "null",
                                    ],
                                },
                            },
                            "required": [
                                "indicator_type",
                                "normalized_value",
                                "action",
                                "reason",
                            ],
                            "additionalProperties": False,
                        },
                    },
                },
                "required": [
                    "request_id",
                    "at_time",
                    "decisions",
                ],
                "additionalProperties": False,
            },
            requires_confirmation=False,
        ),
        ModelToolDefinition(
            name="create_decision_plan",
            description=(
                "Persist an immutable decision plan awaiting "
                "separate human approval. This writes a plan record "
                "but does not modify security lists."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "plan_id": {
                        "type": "string",
                        "minLength": 1,
                    },
                    "message_id": {
                        "type": "string",
                        "minLength": 1,
                    },
                    "request_id": {
                        "type": "string",
                        "minLength": 1,
                    },
                    "created_at": {
                        "type": "string",
                        "minLength": 1,
                    },
                    "decisions": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 128,
                        "items": {
                            "type": "object",
                            "properties": {
                                "indicator_type": {
                                    "type": "string",
                                    "enum": [
                                        "IPV4",
                                        "SHA256",
                                    ],
                                },
                                "normalized_value": {
                                    "type": "string",
                                    "minLength": 1,
                                },
                                "action": {
                                    "type": "string",
                                    "enum": [
                                        "BLOCK",
                                        "EXCEPTION",
                                        "PENDING",
                                    ],
                                },
                                "reason": {
                                    "type": [
                                        "string",
                                        "null",
                                    ],
                                },
                            },
                            "required": [
                                "indicator_type",
                                "normalized_value",
                                "action",
                                "reason",
                            ],
                            "additionalProperties": False,
                        },
                    },
                },
                "required": [
                    "plan_id",
                    "message_id",
                    "request_id",
                    "created_at",
                    "decisions",
                ],
                "additionalProperties": False,
            },
            requires_confirmation=True,
        ),
        ModelToolDefinition(
            name="apply_approved_decision_plan",
            description=(
                "Atomically apply a plan that already has a valid, "
                "unexpired and unused human approval. This modifies "
                "security lists and workflow state."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "plan_id": {
                        "type": "string",
                        "minLength": 1,
                    },
                    "approval_id": {
                        "type": "string",
                        "minLength": 1,
                    },
                    "approved_payload_hash": {
                        "type": "string",
                        "pattern": "^[0-9a-f]{64}$",
                    },
                    "applied_at": {
                        "type": "string",
                        "minLength": 1,
                    },
                },
                "required": [
                    "plan_id",
                    "approval_id",
                    "approved_payload_hash",
                    "applied_at",
                ],
                "additionalProperties": False,
            },
            requires_confirmation=True,
        ),
    )