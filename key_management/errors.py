"""Exceptions of the Key Management System."""

from __future__ import annotations


class KMSError(Exception):
    """Base class for all KMS errors."""


class KeyNotFoundError(KMSError, LookupError):
    def __init__(self, message: str = "Session key not found") -> None:
        super().__init__(message)


class KeyAccessDeniedError(KMSError, PermissionError):
    """The authenticated user may not use or manage this key."""

    def __init__(self, message: str = "You are not authorised to access this key") -> None:
        super().__init__(message)


class KeyInactiveError(KMSError):
    """The key may not be used for this operation (expired, rotated or revoked)."""


class KeyExpiredError(KeyInactiveError):
    def __init__(self, message: str = "Session key has expired") -> None:
        super().__init__(message)


class KeyRotatedError(KeyInactiveError):
    def __init__(self, message: str = "Session key was rotated; use its replacement") -> None:
        super().__init__(message)


class KeyRevokedError(KeyInactiveError):
    def __init__(self, message: str = "Session key has been revoked") -> None:
        super().__init__(message)


class KeyUnwrapError(KMSError):
    """RSA-OAEP unwrapping failed: wrong private key, wrong context, or modified data."""

    def __init__(self, message: str = "Could not unwrap the session key") -> None:
        super().__init__(message)


class KeySignatureError(KMSError):
    """The session key is not signed by a participant: it may have been planted by someone else."""

    def __init__(self, message: str = "Session key signature is invalid: key not trusted") -> None:
        super().__init__(message)


class UntrustedPublicKeyError(KMSError):
    """The public key does not match the fingerprint expected for this user."""

    def __init__(self, message: str = "Public key fingerprint does not match: key not trusted") -> None:
        super().__init__(message)
