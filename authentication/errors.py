"""Exceptions of the Authentication module."""

from __future__ import annotations


class AuthError(Exception):
    """Base class for all authentication errors."""


class ValidationError(AuthError, ValueError):
    """The username or password does not meet the input rules."""


class UsernameTakenError(AuthError):
    """Registration failed because the username already exists (case-insensitive)."""

    def __init__(self, message: str = "This username is already registered") -> None:
        super().__init__(message)


class InvalidCredentialsError(AuthError):
    """Unknown username or wrong password (deliberately the same error)."""

    def __init__(self, message: str = "Invalid username or password") -> None:
        super().__init__(message)


class AccountLockedError(InvalidCredentialsError):
    """Too many failed logins for this username; refused until the lock expires."""

    def __init__(self, message: str = "Too many failed login attempts: try again later") -> None:
        super().__init__(message)


class PrivateKeyDecryptionError(AuthError):
    """The stored private key could not be decrypted or does not match the public key."""

    def __init__(self, message: str = "The stored private key is corrupted or was modified") -> None:
        super().__init__(message)


class NotAuthenticatedError(AuthError, PermissionError):
    """No valid session: never logged in, logged out, expired, or forged."""

    def __init__(self, message: str = "Authentication required: please log in") -> None:
        super().__init__(message)


class UserNotFoundError(AuthError, LookupError):
    """Lookup of a user (e.g."""

    def __init__(self, message: str = "No such user") -> None:
        super().__init__(message)
