import json

import pytest

from secure_ioc_agent.backend.decision_validation import (
    CustomerDecisionAction,
)
from secure_ioc_agent.ingestion.indicator import IndicatorType
from secure_ioc_agent.providers.decision_parser import (
    MAX_CANDIDATE_DECISIONS,
    MAX_DECISION_OUTPUT_CHARACTERS,
    DecisionOutputParseError,
    parse_candidate_decisions,
)
from secure_ioc_agent.providers.models import (
    ModelResponse,
    ModelUsage,
)


def create_response(
    content: str,
) -> ModelResponse:
    """Create one synthetic provider-independent model response."""
    return ModelResponse(
        provider="synthetic-provider",
        model="synthetic-model",
        content=content,
        usage=ModelUsage(
            input_tokens=10,
            output_tokens=5,
            total_tokens=15,
        ),
        duration_ms=25,
        finish_reason="stop",
    )


def test_parses_block_exception_and_pending_decisions() -> None:
    response = create_response(
        json.dumps(
            {
                "decisions": [
                    {
                        "indicator_type": "IPV4",
                        "normalized_value": "203.0.113.18",
                        "action": "BLOCK",
                        "reason": None,
                    },
                    {
                        "indicator_type": "SHA256",
                        "normalized_value": "A" * 64,
                        "action": "EXCEPTION",
                        "reason": (
                            "Servizio autorizzato del cliente"
                        ),
                    },
                    {
                        "indicator_type": "IPV4",
                        "normalized_value": "198.51.100.24",
                        "action": "PENDING",
                        "reason": (
                            "Sono necessarie ulteriori verifiche"
                        ),
                    },
                ]
            },
            separators=(",", ":"),
        )
    )

    parsed = parse_candidate_decisions(response)

    assert len(parsed.decisions) == 3

    block_decision = parsed.decisions[0]
    exception_decision = parsed.decisions[1]
    pending_decision = parsed.decisions[2]

    assert block_decision.indicator.indicator_type is (
        IndicatorType.IPV4
    )
    assert block_decision.indicator.value == "203.0.113.18"
    assert block_decision.action is CustomerDecisionAction.BLOCK
    assert block_decision.reason is None

    assert exception_decision.indicator.indicator_type is (
        IndicatorType.SHA256
    )
    assert exception_decision.indicator.value == "a" * 64
    assert exception_decision.action is (
        CustomerDecisionAction.EXCEPTION
    )
    assert exception_decision.reason == (
        "Servizio autorizzato del cliente"
    )

    assert pending_decision.action is (
        CustomerDecisionAction.PENDING
    )
    assert pending_decision.reason == (
        "Sono necessarie ulteriori verifiche"
    )


def test_accepts_pending_without_reason() -> None:
    response = create_response(
        
            '{"decisions":['
            '{"indicator_type":"IPV4",'
            '"normalized_value":"203.0.113.18",'
            '"action":"PENDING",'
            '"reason":null}'
            ']}'
        
    )

    parsed = parse_candidate_decisions(response)

    assert parsed.decisions[0].reason is None


@pytest.mark.parametrize(
    "content",
    [
        "",
        "not json",
        "[]",
        "null",
        '"text"',
        (
            "```json\n"
            '{"decisions":[]}'
            "\n```"
        ),
        (
            "Risposta: "
            '{"decisions":[]}'
        ),
        (
            '{"decisions":[]} '
        ),
        (
            ' {"decisions":[]}'
        ),
    ],
)
def test_rejects_non_strict_json_document(
    content: str,
) -> None:
    with pytest.raises(DecisionOutputParseError):
        parse_candidate_decisions(
            create_response(content)
        )


def test_rejects_extra_top_level_field() -> None:
    response = create_response(
        
            '{"decisions":['
            '{"indicator_type":"IPV4",'
            '"normalized_value":"203.0.113.18",'
            '"action":"BLOCK",'
            '"reason":null}'
            '],'
            '"summary":"extra"}'
        
    )

    with pytest.raises(
        DecisionOutputParseError,
        match="required schema",
    ):
        parse_candidate_decisions(response)


def test_rejects_extra_decision_field() -> None:
    response = create_response(
        
            '{"decisions":['
            '{"indicator_type":"IPV4",'
            '"normalized_value":"203.0.113.18",'
            '"action":"BLOCK",'
            '"reason":null,'
            '"confidence":0.99}'
            ']}'
        
    )

    with pytest.raises(
        DecisionOutputParseError,
        match="required schema",
    ):
        parse_candidate_decisions(response)


def test_rejects_duplicate_json_field() -> None:
    response = create_response(
        
            '{"decisions":['
            '{"indicator_type":"IPV4",'
            '"indicator_type":"SHA256",'
            '"normalized_value":"203.0.113.18",'
            '"action":"BLOCK",'
            '"reason":null}'
            ']}'
        
    )

    with pytest.raises(
        DecisionOutputParseError,
        match="Duplicate JSON field",
    ):
        parse_candidate_decisions(response)


@pytest.mark.parametrize(
    (
        "indicator_type",
        "normalized_value",
    ),
    [
        (
            "DOMAIN",
            "example.test",
        ),
        (
            "URL",
            "https://example.test",
        ),
        (
            "IPV4",
            "203.0.113.256",
        ),
        (
            "IPV4",
            "203.0.113.18 ",
        ),
        (
            "SHA256",
            "abc",
        ),
    ],
)
def test_rejects_invalid_indicator(
    indicator_type: str,
    normalized_value: str,
) -> None:
    content = json.dumps(
        {
            "decisions": [
                {
                    "indicator_type": indicator_type,
                    "normalized_value": normalized_value,
                    "action": "BLOCK",
                    "reason": None,
                }
            ]
        },
        separators=(",", ":"),
    )

    with pytest.raises(DecisionOutputParseError):
        parse_candidate_decisions(
            create_response(content)
        )


@pytest.mark.parametrize(
    "action",
    [
        "DELETE",
        "ALLOW",
        "block",
        "",
    ],
)
def test_rejects_invalid_action(
    action: str,
) -> None:
    content = json.dumps(
        {
            "decisions": [
                {
                    "indicator_type": "IPV4",
                    "normalized_value": "203.0.113.18",
                    "action": action,
                    "reason": None,
                }
            ]
        },
        separators=(",", ":"),
    )

    with pytest.raises(
        DecisionOutputParseError,
        match="required schema",
    ):
        parse_candidate_decisions(
            create_response(content)
        )


@pytest.mark.parametrize(
    "reason",
    [
        None,
        "",
        "   ",
        " reason",
        "reason ",
    ],
)
def test_rejects_exception_without_canonical_reason(
    reason: str | None,
) -> None:
    content = json.dumps(
        {
            "decisions": [
                {
                    "indicator_type": "IPV4",
                    "normalized_value": "203.0.113.18",
                    "action": "EXCEPTION",
                    "reason": reason,
                }
            ]
        },
        separators=(",", ":"),
    )

    with pytest.raises(DecisionOutputParseError):
        parse_candidate_decisions(
            create_response(content)
        )


def test_rejects_block_with_reason() -> None:
    response = create_response(
        
            '{"decisions":['
            '{"indicator_type":"IPV4",'
            '"normalized_value":"203.0.113.18",'
            '"action":"BLOCK",'
            '"reason":"Not allowed for BLOCK"}'
            ']}'
        
    )

    with pytest.raises(DecisionOutputParseError):
        parse_candidate_decisions(response)


def test_rejects_empty_decision_collection() -> None:
    response = create_response(
        '{"decisions":[]}'
    )

    with pytest.raises(
        DecisionOutputParseError,
        match="required schema",
    ):
        parse_candidate_decisions(response)


def test_rejects_too_many_decisions() -> None:
    decisions = [
        {
            "indicator_type": "IPV4",
            "normalized_value": "203.0.113.18",
            "action": "PENDING",
            "reason": None,
        }
        for _ in range(
            MAX_CANDIDATE_DECISIONS + 1
        )
    ]

    response = create_response(
        json.dumps(
            {
                "decisions": decisions,
            },
            separators=(",", ":"),
        )
    )

    with pytest.raises(
        DecisionOutputParseError,
        match="required schema",
    ):
        parse_candidate_decisions(response)


def test_rejects_oversized_model_output() -> None:
    response = create_response(
        "x" * (
            MAX_DECISION_OUTPUT_CHARACTERS + 1
        )
    )

    with pytest.raises(
        DecisionOutputParseError,
        match="maximum allowed size",
    ):
        parse_candidate_decisions(response)