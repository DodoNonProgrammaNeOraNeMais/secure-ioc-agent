"""Strict parsing of candidate IOC decisions produced by a model."""

import json
from dataclasses import dataclass
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from secure_ioc_agent.backend.decision_validation import (
    CustomerDecisionAction,
    CustomerIndicatorDecision,
)
from secure_ioc_agent.ingestion.indicator import Indicator
from secure_ioc_agent.ingestion.indicator_validator import (
    IndicatorValidationError,
)
from secure_ioc_agent.providers.models import ModelResponse

MAX_DECISION_OUTPUT_CHARACTERS = 65_536
MAX_CANDIDATE_DECISIONS = 128


class DecisionOutputParseError(ValueError):
    """Raised when model output is not valid candidate-decision JSON."""


class CandidateDecisionJson(BaseModel):
    """Strict JSON schema for one model-proposed IOC decision."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
    )

    indicator_type: Literal[
        "IPV4",
        "SHA256",
    ]
    normalized_value: str = Field(
        min_length=1,
        max_length=512,
    )
    action: Literal[
        "BLOCK",
        "EXCEPTION",
        "PENDING",
    ]
    reason: str | None = Field(
        default=None,
        max_length=2_000,
    )

    @field_validator(
        "normalized_value",
        mode="after",
    )
    @classmethod
    def reject_surrounding_ioc_whitespace(
        cls,
        value: str,
    ) -> str:
        """Require the model to return an already trimmed IOC."""
        if value != value.strip():
            raise ValueError(
                "normalized_value must not contain "
                "surrounding whitespace"
            )

        return value

    @field_validator(
        "reason",
        mode="after",
    )
    @classmethod
    def reject_surrounding_reason_whitespace(
        cls,
        value: str | None,
    ) -> str | None:
        """Reject blank or non-canonical optional reasons."""
        if value is None:
            return None

        if value != value.strip():
            raise ValueError(
                "reason must not contain surrounding whitespace"
            )

        if not value:
            raise ValueError(
                "reason must be null or non-blank text"
            )

        return value

    @model_validator(mode="after")
    def validate_action_reason(
        self,
    ) -> "CandidateDecisionJson":
        """Validate action-specific reason requirements."""
        if (
            self.action == "EXCEPTION"
            and self.reason is None
        ):
            raise ValueError(
                "EXCEPTION requires a non-blank reason"
            )

        if (
            self.action == "BLOCK"
            and self.reason is not None
        ):
            raise ValueError(
                "BLOCK reason must be null"
            )

        return self


class CandidateDecisionDocument(BaseModel):
    """Strict top-level JSON document produced by the model."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
    )

    decisions: list[CandidateDecisionJson] = Field(
        min_length=1,
        max_length=MAX_CANDIDATE_DECISIONS,
    )


@dataclass(frozen=True, slots=True)
class ParsedCandidateDecisions:
    """Immutable candidate decisions parsed from one model response."""

    decisions: tuple[CustomerIndicatorDecision, ...]


def parse_candidate_decisions(
    response: ModelResponse,
) -> ParsedCandidateDecisions:
    """Parse strict JSON into validated domain decision candidates."""
    raw_content = response.content

    if len(raw_content) > MAX_DECISION_OUTPUT_CHARACTERS:
        raise DecisionOutputParseError(
            "Model decision output exceeds the maximum allowed size"
        )

    if raw_content != raw_content.strip():
        raise DecisionOutputParseError(
            "Model decision output must not contain "
            "surrounding whitespace"
        )

    try:
        payload = json.loads(
            raw_content,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as exc:
        raise DecisionOutputParseError(
            "Model decision output must be one valid JSON object"
        ) from exc
    except DecisionOutputParseError:
        raise

    if not isinstance(payload, dict):
        raise DecisionOutputParseError(
            "Model decision output must be a JSON object"
        )

    try:
        document = CandidateDecisionDocument.model_validate(
            payload
        )
    except ValidationError as exc:
        raise DecisionOutputParseError(
            "Model decision output does not match "
            "the required schema"
        ) from exc

    domain_decisions = tuple(
        _to_domain_decision(candidate)
        for candidate in document.decisions
    )

    return ParsedCandidateDecisions(
        decisions=domain_decisions
    )


def _reject_duplicate_keys(
    pairs: list[tuple[str, object]],
) -> dict[str, object]:
    """Build a JSON object while rejecting duplicate field names."""
    result: dict[str, object] = {}

    for key, value in pairs:
        if key in result:
            raise DecisionOutputParseError(
                f"Duplicate JSON field is not allowed: {key}"
            )

        result[key] = value

    return result


def _to_domain_decision(
    candidate: CandidateDecisionJson,
) -> CustomerIndicatorDecision:
    """Convert strict JSON data into domain decision objects."""
    try:
        indicator = Indicator.from_raw(
            indicator_type=candidate.indicator_type,
            value=candidate.normalized_value,
        )
    except IndicatorValidationError as exc:
        raise DecisionOutputParseError(
            f"Model returned an invalid indicator: {exc}"
        ) from exc

    try:
        action = CustomerDecisionAction(
            candidate.action
        )
    except ValueError as exc:
        raise DecisionOutputParseError(
            "Model returned an unsupported decision action"
        ) from exc

    return CustomerIndicatorDecision(
        indicator=indicator,
        action=action,
        reason=candidate.reason,
    )