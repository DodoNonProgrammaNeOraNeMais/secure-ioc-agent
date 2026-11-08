import json
from pathlib import Path

import pytest

from secure_ioc_agent.audit.jsonl_logger import (
    JsonlAuditLogger,
)
from secure_ioc_agent.harness.decision_loop import (
    DecisionAgentHarness,
)
from secure_ioc_agent.harness.models import (
    HarnessConfiguration,
    HarnessStopReason,
)
from secure_ioc_agent.providers.decision_proposal import (
    DecisionProposalRequest,
    ExpectedIndicatorContext,
)
from secure_ioc_agent.providers.models import (
    ModelMessage,
    ModelProviderConnectionError,
    ModelResponse,
    ModelUsage,
)


class SequenceModelProvider:
    """Return deterministic responses or errors in sequence."""

    def __init__(
        self,
        outcomes: list[
            ModelResponse | Exception
        ],
    ) -> None:
        self._outcomes = outcomes
        self.call_count = 0
        self.received_messages: list[
            tuple[ModelMessage, ...]
        ] = []

    def complete(
        self,
        messages: tuple[ModelMessage, ...],
    ) -> ModelResponse:
        self.received_messages.append(messages)

        outcome = self._outcomes[self.call_count]
        self.call_count += 1

        if isinstance(outcome, Exception):
            raise outcome

        return outcome


def create_request() -> DecisionProposalRequest:
    """Return one bounded synthetic decision request."""
    return DecisionProposalRequest(
        request_id="REQ-0001",
        message_id="MSG-0001",
        message_subject="Risposta alla richiesta",
        message_body=(
            "Confermiamo il blocco di 203.0.113.18."
        ),
        expected_indicators=(
            ExpectedIndicatorContext(
                indicator_type="IPV4",
                normalized_value="203.0.113.18",
                proposed_action="BLOCK",
            ),
        ),
    )


def create_valid_response() -> ModelResponse:
    """Return one valid strict decision response."""
    return ModelResponse(
        provider="fake-provider",
        model="fake-model",
        content=(
            '{"decisions":['
            '{"indicator_type":"IPV4",'
            '"normalized_value":"203.0.113.18",'
            '"action":"BLOCK",'
            '"reason":null}'
            ']}'
        ),
        usage=ModelUsage(
            input_tokens=20,
            output_tokens=10,
            total_tokens=30,
        ),
        duration_ms=40,
        finish_reason="stop",
    )


def read_events(
    log_path: Path,
) -> list[dict[str, object]]:
    """Read all structured audit events."""
    return [
        json.loads(line)
        for line in log_path.read_text(
            encoding="utf-8"
        ).splitlines()
    ]


def test_completes_on_first_valid_response(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "audit.jsonl"
    provider = SequenceModelProvider(
        [create_valid_response()]
    )
    harness = DecisionAgentHarness(
        provider=provider,
        audit_logger=JsonlAuditLogger(log_path),
    )

    result = harness.run(
        run_id="RUN-0001",
        request=create_request(),
    )

    assert result.completed is True
    assert result.stop_reason is HarnessStopReason.COMPLETED
    assert result.iterations == 1
    assert len(result.decisions) == 1
    assert result.token_usage.input_tokens == 20
    assert result.token_usage.output_tokens == 10
    assert result.token_usage.total_tokens == 30
    assert result.provider == "fake-provider"
    assert result.model == "fake-model"
    assert provider.call_count == 1

    event_names = [
        event["event"]
        for event in read_events(log_path)
    ]

    assert event_names == [
        "RUN_STARTED",
        "MODEL_REQUEST",
        "MODEL_RESPONSE",
        "STOP_CONDITION",
        "RUN_COMPLETED",
    ]


def test_retries_after_invalid_model_output(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "audit.jsonl"
    invalid_response = ModelResponse(
        provider="fake-provider",
        model="fake-model",
        content="```json\n{}\n```",
        usage=ModelUsage(
            input_tokens=5,
            output_tokens=5,
            total_tokens=10,
        ),
        duration_ms=20,
        finish_reason="stop",
    )
    provider = SequenceModelProvider(
        [
            invalid_response,
            create_valid_response(),
        ]
    )
    harness = DecisionAgentHarness(
        provider=provider,
        audit_logger=JsonlAuditLogger(log_path),
        configuration=HarnessConfiguration(
            max_iterations=2
        ),
    )

    result = harness.run(
        run_id="RUN-0001",
        request=create_request(),
    )

    assert result.completed is True
    assert result.iterations == 2
    assert provider.call_count == 2

    event_names = [
        event["event"]
        for event in read_events(log_path)
    ]

    assert event_names == [
        "RUN_STARTED",
        "MODEL_REQUEST",
        "MODEL_ERROR",
        "MODEL_REQUEST",
        "MODEL_RESPONSE",
        "STOP_CONDITION",
        "RUN_COMPLETED",
    ]


def test_stops_after_repeated_provider_errors(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "audit.jsonl"
    provider = SequenceModelProvider(
        [
            ModelProviderConnectionError(
                "Synthetic connection failure"
            ),
            ModelProviderConnectionError(
                "Synthetic connection failure"
            ),
        ]
    )
    harness = DecisionAgentHarness(
        provider=provider,
        audit_logger=JsonlAuditLogger(log_path),
        configuration=HarnessConfiguration(
            max_iterations=2
        ),
    )

    result = harness.run(
        run_id="RUN-0001",
        request=create_request(),
    )

    assert result.completed is False
    assert result.stop_reason is (
        HarnessStopReason.PROVIDER_ERROR
    )
    assert result.iterations == 2
    assert result.decisions == ()
    assert result.token_usage.total_tokens == 0
    assert result.last_error_type == (
        "ModelProviderConnectionError"
    )
    assert provider.call_count == 2

    events = read_events(log_path)

    assert events[-2]["event"] == "STOP_CONDITION"
    assert events[-1]["event"] == "RUN_FAILED"
    assert events[-1]["success"] is False


def test_stops_after_repeated_invalid_output(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "audit.jsonl"
    invalid_response = ModelResponse(
        provider="fake-provider",
        model="fake-model",
        content="not json",
        usage=ModelUsage(
            input_tokens=5,
            output_tokens=5,
            total_tokens=10,
        ),
        duration_ms=20,
        finish_reason="stop",
    )
    provider = SequenceModelProvider(
        [
            invalid_response,
            invalid_response,
        ]
    )
    harness = DecisionAgentHarness(
        provider=provider,
        audit_logger=JsonlAuditLogger(log_path),
        configuration=HarnessConfiguration(
            max_iterations=2
        ),
    )

    result = harness.run(
        run_id="RUN-0001",
        request=create_request(),
    )

    assert result.completed is False
    assert result.stop_reason is (
        HarnessStopReason.INVALID_MODEL_OUTPUT
    )
    assert result.iterations == 2
    assert result.last_error_type == (
        "DecisionOutputParseError"
    )


@pytest.mark.parametrize(
    "max_iterations",
    [
        0,
        -1,
        9,
        True,
    ],
)
def test_rejects_invalid_iteration_limit(
    tmp_path: Path,
    max_iterations: int,
) -> None:
    provider = SequenceModelProvider(
        [create_valid_response()]
    )

    with pytest.raises(
        ValueError,
        match="between 1 and 8",
    ):
        DecisionAgentHarness(
            provider=provider,
            audit_logger=JsonlAuditLogger(
                tmp_path / "audit.jsonl"
            ),
            configuration=HarnessConfiguration(
                max_iterations=max_iterations
            ),
        )


@pytest.mark.parametrize(
    "run_id",
    [
        "",
        " RUN-0001",
        "RUN-0001 ",
    ],
)
def test_rejects_invalid_run_id(
    tmp_path: Path,
    run_id: str,
) -> None:
    log_path = tmp_path / "audit.jsonl"
    provider = SequenceModelProvider(
        [create_valid_response()]
    )
    harness = DecisionAgentHarness(
        provider=provider,
        audit_logger=JsonlAuditLogger(log_path),
    )

    with pytest.raises(ValueError):
        harness.run(
            run_id=run_id,
            request=create_request(),
        )

    assert provider.call_count == 0
    assert not log_path.exists()