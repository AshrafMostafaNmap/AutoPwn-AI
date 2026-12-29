"""Passwords (argon2id) and random tokens."""
from __future__ import annotations

import re
import secrets
from functools import cache

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from ..domain import sha256_text

USERNAME = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
MIN_PASSWORD, MAX_PASSWORD = 12, 256
_HASHER = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=4)     # RFC 9106, second recommended option


@cache
def _nobody() -> str:
    return _HASHER.hash(secrets.token_hex(16))


def hash_password(password: str) -> str:
    return _HASHER.hash(password)


def verify_password(stored: str | None, password: str) -> bool:
    """An unknown user (stored is None) takes as long as a known one."""
    try:
        return _HASHER.verify(stored or _nobody(), password[:MAX_PASSWORD]) and stored is not None
    except (VerificationError, InvalidHashError):
        return False


def needs_rehash(stored: str) -> bool:
    return _HASHER.check_needs_rehash(stored)


def password_problem(password: str, username: str = "") -> str:
    if len(password) < MIN_PASSWORD:
        return f"a password has at least {MIN_PASSWORD} characters"
    if len(password) > MAX_PASSWORD:
        return f"a password has at most {MAX_PASSWORD} characters"
    if len(set(password)) < 6 or (username and username in password.lower()):
        return "that password is too easy to guess"
    return ""


def temporary_password() -> str:
    """20 characters, easy to read out, to be changed at the first login."""
    letters = "abcdefghjkmnpqrstuvwxyz23456789"
    return "-".join("".join(secrets.choice(letters) for _ in range(5)) for _ in range(4))


def token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(value: str) -> str:
    """Tokens are long and random, so a plain hash is enough; only passwords need a slow one."""
    return sha256_text(value)
