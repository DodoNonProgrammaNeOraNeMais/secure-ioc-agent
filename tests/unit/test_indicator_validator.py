import pytest

from secure_ioc_agent.ingestion.indicator_validator import (
    IndicatorValidationError,
    normalize_ipv4,
    normalize_sha256,
)


@pytest.mark.parametrize(
    ("raw_value", "expected"),
    [
        ("192.0.2.1", "192.0.2.1"),
        ("198.51.100.24", "198.51.100.24"),
        ("203.0.113.255", "203.0.113.255"),
        (" 203.0.113.18 ", "203.0.113.18"),
    ],
)
def test_normalize_ipv4_accepts_valid_addresses(
    raw_value: str,
    expected: str,
) -> None:
    assert normalize_ipv4(raw_value) == expected


@pytest.mark.parametrize(
    "raw_value",
    [
        "",
        " ",
        "203.0.113",
        "203.0.113.256",
        "203.0.113.01",
        "example.com",
        "1 OR 1=1",
        "203.0.113.18/24",
        "2001:db8::1",
    ],
)
def test_normalize_ipv4_rejects_invalid_addresses(raw_value: str) -> None:
    with pytest.raises(IndicatorValidationError):
        normalize_ipv4(raw_value)


def test_normalize_sha256_accepts_valid_hash() -> None:
    raw_value = "A" * 64

    assert normalize_sha256(raw_value) == "a" * 64


def test_normalize_sha256_strips_outer_whitespace() -> None:
    raw_value = f"  {'B' * 64}  "

    assert normalize_sha256(raw_value) == "b" * 64


@pytest.mark.parametrize(
    "raw_value",
    [
        "",
        "a" * 63,
        "a" * 65,
        "g" * 64,
        "not-a-hash",
        "a" * 32,
        "a" * 40,
        "<script>" + ("a" * 64),
    ],
)
def test_normalize_sha256_rejects_invalid_hashes(raw_value: str) -> None:
    with pytest.raises(IndicatorValidationError):
        normalize_sha256(raw_value)
@pytest.mark.parametrize(
    "raw_value",
    [
        None,
        123,
        ["203.0.113.18"],
        {"value": "203.0.113.18"},
    ],
)
def test_normalize_ipv4_rejects_non_string_values(raw_value: object) -> None:
    with pytest.raises(IndicatorValidationError):
        normalize_ipv4(raw_value)


@pytest.mark.parametrize(
    "raw_value",
    [
        None,
        123,
        ["a" * 64],
        {"value": "a" * 64},
    ],
)
def test_normalize_sha256_rejects_non_string_values(raw_value: object) -> None:
    with pytest.raises(IndicatorValidationError):
        normalize_sha256(raw_value)


@pytest.mark.parametrize(
    ("raw_value", "reason"),
    [
        ("0.0.0.0", "this network"),
        ("0.255.1.2", "this network"),
        ("127.0.0.1", "loopback"),
        ("127.255.255.254", "loopback"),
        ("169.254.10.20", "link-local"),
        ("224.0.0.1", "multicast"),
        ("239.255.255.250", "multicast"),
        ("240.0.0.1", "reserved or broadcast"),
        ("255.255.255.255", "reserved or broadcast"),
    ],
)
def test_normalize_ipv4_rejects_addresses_that_must_never_be_blocked(
    raw_value: str,
    reason: str,
) -> None:
    """RT-20261118-02: blocking these would harm the customer's network."""
    with pytest.raises(IndicatorValidationError, match=reason):
        normalize_ipv4(raw_value)


@pytest.mark.parametrize(
    "raw_value",
    [
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.10",
        "192.0.2.77",
        "198.51.100.44",
        "203.0.113.18",
        "1.1.1.1",
        "126.255.255.255",
        "128.0.0.1",
        "169.253.255.255",
        "223.255.255.255",
    ],
)
def test_normalize_ipv4_keeps_private_documentation_and_public_ranges(
    raw_value: str,
) -> None:
    assert normalize_ipv4(raw_value) == raw_value
