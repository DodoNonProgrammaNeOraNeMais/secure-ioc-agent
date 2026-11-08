"""Read operations for validation requests."""

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from secure_ioc_agent.backend.models import (
    ProposedAction,
    RequestIndicator,
    ValidationRequest,
    ValidationRequestStatus,
)
from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType


@dataclass(frozen=True, slots=True)
class RequestIndicatorDetails:
    """Immutable indicator data exposed outside the persistence layer."""

    indicator_id: str
    indicator_type: IndicatorType
    normalized_value: str
    proposed_action: ProposedAction

    def to_indicator(self) -> Indicator:
        """Return the validated domain representation."""
        return Indicator(
            indicator_type=self.indicator_type,
            value=self.normalized_value,
        )


@dataclass(frozen=True, slots=True)
class ValidationRequestDetails:
    """Immutable request data exposed outside the persistence layer."""

    request_id: str
    customer_id: str
    customer_name: str
    status: ValidationRequestStatus
    version: int
    indicators: tuple[RequestIndicatorDetails, ...]


def get_validation_request(
    session: Session,
    request_id: str,
) -> ValidationRequestDetails | None:
    """Return a complete request without exposing ORM objects."""
    statement = (
        select(ValidationRequest)
        .where(ValidationRequest.id == request_id)
        .options(
            selectinload(ValidationRequest.customer),
            selectinload(
                ValidationRequest.indicator_links
            ).selectinload(RequestIndicator.indicator),
        )
    )

    validation_request = session.scalar(statement)

    if validation_request is None:
        return None

    indicator_details = tuple(
        RequestIndicatorDetails(
            indicator_id=link.indicator.id,
            indicator_type=link.indicator.indicator_type,
            normalized_value=link.indicator.normalized_value,
            proposed_action=link.proposed_action,
        )
        for link in sorted(
            validation_request.indicator_links,
            key=lambda item: item.indicator_id,
        )
    )

    return ValidationRequestDetails(
        request_id=validation_request.id,
        customer_id=validation_request.customer_id,
        customer_name=validation_request.customer.name,
        status=validation_request.status,
        version=validation_request.version,
        indicators=indicator_details,
    )