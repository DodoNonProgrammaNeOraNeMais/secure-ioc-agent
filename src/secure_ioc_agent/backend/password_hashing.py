"""Password hashing with scrypt from the standard library.

scrypt is a deliberately slow and memory-hard function: guessing
passwords from a stolen hash costs time and memory for every attempt.
The salt is a random value stored next to the hash, so that two equal
passwords never produce the same hash.
"""

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SALT_BYTES = 16

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256

HASH_PARAMETERS = (
    f"scrypt$n={SCRYPT_N}$r={SCRYPT_R}$p={SCRYPT_P}$dklen={SCRYPT_DKLEN}"
)

_PARAMETERS_PATTERN = re.compile(
    r"^scrypt\$n=(\d{1,7})\$r=(\d{1,2})\$p=(\d{1,2})\$dklen=(\d{1,3})$"
)
# Fixed salt for the hash computed when the account does not exist, so
# that the response time does not reveal which identifiers are real.
_DUMMY_SALT = b"\x00" * SALT_BYTES


class PasswordPolicyError(ValueError):
    """Raised when a new password does not respect the policy."""


@dataclass(frozen=True, slots=True)
class PasswordRecord:
    """Stored form of one password; never contains the password."""

    password_hash: bytes
    salt: bytes
    parameters: str


def hash_new_password(password: str) -> PasswordRecord:
    """Check the policy and hash a new password with a random salt."""
    if not isinstance(password, str):
        raise TypeError("Password must be a string")

    if len(password) < MIN_PASSWORD_LENGTH:
        raise PasswordPolicyError(
            f"Password must contain at least {MIN_PASSWORD_LENGTH} characters"
        )

    if len(password) > MAX_PASSWORD_LENGTH:
        raise PasswordPolicyError(
            f"Password must contain at most {MAX_PASSWORD_LENGTH} characters"
        )

    salt = secrets.token_bytes(SALT_BYTES)

    return PasswordRecord(
        password_hash=_scrypt(
            password,
            salt,
            SCRYPT_N,
            SCRYPT_R,
            SCRYPT_P,
            SCRYPT_DKLEN,
        ),
        salt=salt,
        parameters=HASH_PARAMETERS,
    )


def verify_password(
    password: str,
    record: PasswordRecord,
) -> bool:
    """Return whether the password matches, comparing in constant time."""
    parameters = _parse_parameters(record.parameters)

    if (
        parameters is None
        or len(password) > MAX_PASSWORD_LENGTH
        or len(record.salt) != SALT_BYTES
    ):
        burn_verification_time(password)
        return False

    n, r, p, dklen = parameters
    candidate = _scrypt(password, record.salt, n, r, p, dklen)

    return hmac.compare_digest(candidate, record.password_hash)


def burn_verification_time(password: str) -> None:
    """Compute one discarded hash, as slow as a real verification."""
    _scrypt(
        password[:MAX_PASSWORD_LENGTH],
        _DUMMY_SALT,
        SCRYPT_N,
        SCRYPT_R,
        SCRYPT_P,
        SCRYPT_DKLEN,
    )


def _parse_parameters(
    raw_value: str,
) -> tuple[int, int, int, int] | None:
    """Parse stored parameters, refusing weaker or oversized values."""
    match = _PARAMETERS_PATTERN.fullmatch(raw_value)

    if match is None:
        return None

    n, r, p, dklen = (int(group) for group in match.groups())

    if (
        n < SCRYPT_N
        or n > 2**17
        or n & (n - 1) != 0
        or r != SCRYPT_R
        or p != SCRYPT_P
        or dklen != SCRYPT_DKLEN
    ):
        return None

    return n, r, p, dklen


def _scrypt(
    password: str,
    salt: bytes,
    n: int,
    r: int,
    p: int,
    dklen: int,
) -> bytes:
    """Derive the scrypt key of one password."""
    return hashlib.scrypt(
        password.encode("utf-8", errors="surrogatepass"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=dklen,
        maxmem=256 * 1024 * 1024,
    )
