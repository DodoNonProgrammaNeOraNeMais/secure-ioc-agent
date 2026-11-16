import hashlib

import pytest

from secure_ioc_agent.backend.password_hashing import (
    HASH_PARAMETERS,
    PasswordPolicyError,
    PasswordRecord,
    hash_new_password,
    verify_password,
)

VALID_PASSWORD = "una-password-lunga-01"


def test_hash_uses_explicit_scrypt_parameters_and_random_salt() -> None:
    first = hash_new_password(VALID_PASSWORD)
    second = hash_new_password(VALID_PASSWORD)

    assert first.parameters == "scrypt$n=16384$r=8$p=1$dklen=32"
    assert len(first.salt) == 16
    assert len(first.password_hash) == 32
    assert first.salt != second.salt
    assert first.password_hash != second.password_hash
    assert first.password_hash == hashlib.scrypt(
        VALID_PASSWORD.encode("utf-8"),
        salt=first.salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )


def test_verify_accepts_only_the_right_password() -> None:
    record = hash_new_password(VALID_PASSWORD)

    assert verify_password(VALID_PASSWORD, record) is True
    assert verify_password(VALID_PASSWORD + "x", record) is False
    assert verify_password("", record) is False


@pytest.mark.parametrize("length", [0, 1, 11])
def test_rejects_passwords_shorter_than_twelve_characters(
    length: int,
) -> None:
    with pytest.raises(PasswordPolicyError) as error:
        hash_new_password("a" * length)

    assert "12" in str(error.value)


def test_accepts_twelve_characters_and_rejects_oversized_password() -> None:
    assert hash_new_password("a" * 12).parameters == HASH_PARAMETERS

    with pytest.raises(PasswordPolicyError):
        hash_new_password("a" * 257)


def test_policy_error_never_contains_the_password() -> None:
    with pytest.raises(PasswordPolicyError) as error:
        hash_new_password("segreto-1")

    assert "segreto-1" not in str(error.value)


@pytest.mark.parametrize(
    "parameters",
    [
        "scrypt$n=1024$r=8$p=1$dklen=32",
        "scrypt$n=16385$r=8$p=1$dklen=32",
        "scrypt$n=1048576$r=8$p=1$dklen=32",
        "scrypt$n=16384$r=1$p=1$dklen=32",
        "md5",
        "",
    ],
)
def test_verify_refuses_weaker_or_malformed_stored_parameters(
    parameters: str,
) -> None:
    record = hash_new_password(VALID_PASSWORD)
    tampered = PasswordRecord(
        password_hash=record.password_hash,
        salt=record.salt,
        parameters=parameters,
    )

    assert verify_password(VALID_PASSWORD, tampered) is False


def test_verify_compares_with_compare_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[bytes, bytes]] = []
    record = hash_new_password(VALID_PASSWORD)

    def recording_compare(first: bytes, second: bytes) -> bool:
        calls.append((first, second))
        return first == second

    monkeypatch.setattr(
        "secure_ioc_agent.backend.password_hashing.hmac.compare_digest",
        recording_compare,
    )

    assert verify_password(VALID_PASSWORD, record) is True
    assert len(calls) == 1
