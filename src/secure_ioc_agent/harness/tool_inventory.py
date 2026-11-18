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
                "Validate the sender recorded for one received "
                "message: whether it belongs to the customer and was "
                "an authorized contact at the recorded reception "
                "time. Sender and time are read from the stored "
                "message. This does not verify SPF, DKIM or DMARC."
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
            name="get_customer_security_lists",
            description=(
                "Read blocklist and exception entries active now "
                "for one customer. The evaluation time is the "
                "server clock."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "customer_id": {
                        "type": "string",
                        "minLength": 1,
                    },
                },
                "required": [
                    "customer_id",
                ],
                "additionalProperties": False,
            },
            requires_confirmation=False,
        ),
        ModelToolDefinition(
            name="correlate_message_indicators",
            description=(
                "Compare indicators extracted from a received "
                "message with the original validation request. For "
                "each IOC it returns customer_intents: the label of "
                "what the customer asks (BLOCK_REQUESTED, "
                "EXCEPTION_REQUESTED, WAIT_REQUESTED, CONFLICTING, "
                "SUSPICIOUS, UNCLEAR), computed by the server from the "
                "stored message, and message_suspicious when the "
                "message contains instructions for an automated system."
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
                "decisions for one received message against the "
                "security lists active now, without writing data. An "
                "EXCEPTION is refused (EXCEPTION_NOT_REQUESTED) unless "
                "its customer intent is EXCEPTION_REQUESTED and the "
                "message is not suspicious."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "message_id": {
                        "type": "string",
                        "minLength": 1,
                    },
                    "request_id": {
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
                            },
                            "required": [
                                "indicator_type",
                                "normalized_value",
                                "action",
                            ],
                            "additionalProperties": False,
                        },
                    },
                },
                "required": [
                    "message_id",
                    "request_id",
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
                "separate human approval. The message must come from "
                "an authorized contact, must not be already processed "
                "and must cite every decided indicator. The server "
                "assigns the plan ID and returns it in the result: do "
                "not pass one. Decisions carry no reason: for each "
                "EXCEPTION the server quotes the customer's own words "
                "from the stored message and the result only says that "
                "the quotation was recorded. An EXCEPTION is refused "
                "unless the customer explicitly asked for it "
                "(EXCEPTION_REQUESTED) and the message is not "
                "suspicious. The creation time and the "
                "30-day exception expiry come from the server clock. "
                "This writes a plan record but does not modify "
                "security lists."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "message_id": {
                        "type": "string",
                        "minLength": 1,
                    },
                    "request_id": {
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
                            },
                            "required": [
                                "indicator_type",
                                "normalized_value",
                                "action",
                            ],
                            "additionalProperties": False,
                        },
                    },
                },
                "required": [
                    "message_id",
                    "request_id",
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
                "unexpired and unused human approval. The "
                "application time is the server clock. This modifies "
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
                },
                "required": [
                    "plan_id",
                    "approval_id",
                    "approved_payload_hash",
                ],
                "additionalProperties": False,
            },
            requires_confirmation=True,
        ),
    )