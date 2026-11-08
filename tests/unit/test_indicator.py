from dataclasses import FrozenInstanceError

import pytest

from secure_ioc_agent.ingestion.indicator import Indicator, IndicatorType
from secure_ioc_agent.ingestion.indicator_validator import (
    IndicatorValidationError,
)


def test_indicator_normalizes_ipv4() -> None:
    indicator = Indicator(
        indicator_type=IndicatorType.IPV4,
        value=" 203.0.113.18 ",
    )

    assert indicator.indicator_type is IndicatorType.IPV4
    assert indicator.value == "203.0.113.18"


def test_indicator_normalizes_sha256_to_lowercase() -> None:
    indicator = Indicator(
        indicator_type=IndicatorType.SHA256,
        value="A" * 64,
    )

    assert indicator.indicator_type is IndicatorType.SHA256
    assert indicator.value == "a" * 64


def test_indicator_rejects_hash_as_ipv4() -> None:
    with pytest.raises(IndicatorValidationError):
        Indicator(
            indicator_type=IndicatorType.IPV4,
            value="a" * 64,
        )


def test_indicator_rejects_ipv4_as_sha256() -> None:
    with pytest.raises(IndicatorValidationError):
        Indicator(
            indicator_type=IndicatorType.SHA256,
            value="203.0.113.18",
        )


@pytest.mark.parametrize(
    "raw_value",
    [
        None,
        123,
        ["203.0.113.18"],
        {"value": "203.0.113.18"},
    ],
)
def test_indicator_rejects_non_string_values(raw_value: object) -> None:
    with pytest.raises(IndicatorValidationError):
        Indicator(
            indicator_type=IndicatorType.IPV4,
            value=raw_value,
        )


def test_indicator_is_immutable() -> None:
    indicator = Indicator(
        indicator_type=IndicatorType.IPV4,
        value="203.0.113.18",
    )

    with pytest.raises(FrozenInstanceError):
        indicator.value = "198.51.100.24"  # type: ignore[misc]
def test_from_raw_creates_ipv4_indicator() -> None:
    indicator = Indicator.from_raw(
        indicator_type="IPV4",
        value=" 203.0.113.18 ",
    )

    assert indicator == Indicator(
        indicator_type=IndicatorType.IPV4,
        value="203.0.113.18",
    )


def test_from_raw_creates_sha256_indicator() -> None:
    indicator = Indicator.from_raw(
        indicator_type="SHA256",
        value="A" * 64,
    )

    assert indicator == Indicator(
        indicator_type=IndicatorType.SHA256,
        value="a" * 64,
    )


@pytest.mark.parametrize(
    "raw_type",
    [
        "",
        " ",
        "IP",
        "ipv4",
        "sha256",
        "IPV6",
        "DOMAIN",
        "URL",
        "UNKNOWN",
    ],
)
def test_from_raw_rejects_unsupported_string_types(raw_type: str) -> None:
    with pytest.raises(IndicatorValidationError):
        Indicator.from_raw(
            indicator_type=raw_type,
            value="203.0.113.18",
        )


@pytest.mark.parametrize(
    "raw_type",
    [
        None,
        123,
        ["IPV4"],
        {"type": "IPV4"},
    ],
)
def test_from_raw_rejects_non_string_types(raw_type: object) -> None:
    with pytest.raises(IndicatorValidationError):
        Indicator.from_raw(
            indicator_type=raw_type,
            value="203.0.113.18",
        )


def test_from_raw_rejects_value_incompatible_with_type() -> None:
    with pytest.raises(IndicatorValidationError):
        Indicator.from_raw(
            indicator_type="SHA256",
            value="203.0.113.18",
        )

