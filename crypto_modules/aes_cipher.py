"""AES-256-GCM block cipher module (CSE461 Secure Communication Suite, module 1)."""

from __future__ import annotations

import base64
import binascii
from typing import NamedTuple, Union

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes

__all__ = [
    "KEY_SIZE",
    "NONCE_SIZE",
    "TAG_SIZE",
    "AESCipherError",
    "InvalidKeyError",
    "DecryptionError",
    "EncryptedMessage",
    "generate_key",
    "validate_key",
    "key_fingerprint",
    "new_gcm_cipher",
    "encrypt_message",
    "decrypt_message",
    "b64encode",
    "b64decode",
]

KEY_SIZE = 32    # 256-bit key
NONCE_SIZE = 12  # 96-bit nonce, the size recommended for GCM (NIST SP 800-38D)
TAG_SIZE = 16    # 128-bit authentication tag

BytesLike = Union[bytes, bytearray, memoryview]


class AESCipherError(Exception):
    """Base class for all errors raised by this module."""


class InvalidKeyError(AESCipherError, ValueError):
    """The key is not a 32-byte bytes-like object."""


class DecryptionError(AESCipherError):
    """Authentication failed."""

    def __init__(self, message: str = "Decryption failed: message is not authentic") -> None:
        super().__init__(message)


class EncryptedMessage(NamedTuple):
    """Result of :func:`encrypt_message`."""

    ciphertext: bytes
    nonce: bytes
    tag: bytes

    def to_bytes(self) -> bytes:
        """Serialise as ``nonce || ciphertext || tag``."""
        return self.nonce + self.ciphertext + self.tag

    @classmethod
    def from_bytes(cls, data: BytesLike) -> "EncryptedMessage":
        """Parse ``nonce || ciphertext || tag``."""
        data = bytes(data)
        if len(data) < NONCE_SIZE + TAG_SIZE:
            raise DecryptionError("Malformed encrypted message")
        return cls(
            ciphertext=data[NONCE_SIZE:-TAG_SIZE],
            nonce=data[:NONCE_SIZE],
            tag=data[-TAG_SIZE:],
        )

    def to_dict(self) -> dict[str, str]:
        """Base64 fields, ready for JSON (used later by protocol.py)."""
        return {
            "ciphertext": b64encode(self.ciphertext),
            "nonce": b64encode(self.nonce),
            "tag": b64encode(self.tag),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "EncryptedMessage":
        """Inverse of :meth:`to_dict`."""
        try:
            return cls(
                ciphertext=b64decode(data["ciphertext"]),
                nonce=b64decode(data["nonce"]),
                tag=b64decode(data["tag"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise DecryptionError("Malformed encrypted message") from exc


def generate_key() -> bytes:
    """Return a new random 256-bit AES key from the OS CSPRNG."""
    return get_random_bytes(KEY_SIZE)


def validate_key(key: object) -> bytes:
    """Check that ``key`` is a 32-byte bytes-like object and return it as ``bytes``."""
    if not isinstance(key, (bytes, bytearray, memoryview)):
        raise InvalidKeyError(f"AES key must be bytes, not {type(key).__name__}")
    key = bytes(key)
    if len(key) != KEY_SIZE:
        raise InvalidKeyError(f"AES key must be {KEY_SIZE} bytes (got {len(key)})")
    return key


def key_fingerprint(key: BytesLike) -> str:
    """Short public identifier for a key, e.g."""
    digest = SHA256.new(validate_key(key)).hexdigest()
    return f"{digest[:4]}-{digest[4:8]}"


def _to_bytes(data: Union[str, BytesLike], name: str) -> bytes:
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"{name} must be str or bytes, not {type(data).__name__}")


def new_gcm_cipher(key: BytesLike, nonce: BytesLike | None = None):
    """Create a fresh GCM cipher object."""
    key = validate_key(key)
    if nonce is None:
        nonce = get_random_bytes(NONCE_SIZE)
    elif len(nonce) != NONCE_SIZE:
        raise ValueError(f"Nonce must be {NONCE_SIZE} bytes")
    return AES.new(key, AES.MODE_GCM, nonce=bytes(nonce), mac_len=TAG_SIZE)


def b64encode(data: BytesLike) -> str:
    """Standard Base64, returned as an ASCII string."""
    return base64.b64encode(bytes(data)).decode("ascii")


def b64decode(text: Union[str, BytesLike]) -> bytes:
    """Strict Base64 decode."""
    if isinstance(text, str):
        text = "".join(text.split()).encode("ascii", errors="strict")
    try:
        return base64.b64decode(bytes(text), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid Base64 data") from exc


def encrypt_message(
    key: BytesLike,
    plaintext: Union[str, BytesLike],
    aad: Union[str, BytesLike, None] = None,
) -> EncryptedMessage:
    """Encrypt ``plaintext`` (any length) with AES-256-GCM."""
    key = validate_key(key)
    data = _to_bytes(plaintext, "plaintext")
    cipher = new_gcm_cipher(key)
    if aad is not None:
        cipher.update(_to_bytes(aad, "aad"))
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return EncryptedMessage(ciphertext=ciphertext, nonce=cipher.nonce, tag=tag)


def decrypt_message(
    key: BytesLike,
    ciphertext: BytesLike,
    nonce: BytesLike,
    tag: BytesLike,
    aad: Union[str, BytesLike, None] = None,
) -> bytes:
    """Decrypt and verify an AES-256-GCM message and return the plaintext bytes."""
    key = validate_key(key)
    try:
        nonce = bytes(nonce)
        tag = bytes(tag)
        ciphertext = bytes(ciphertext)
        if len(nonce) != NONCE_SIZE or len(tag) != TAG_SIZE:
            raise ValueError("bad nonce/tag length")
        cipher = new_gcm_cipher(key, nonce)
        if aad is not None:
            cipher.update(_to_bytes(aad, "aad"))
        return cipher.decrypt_and_verify(ciphertext, tag)
    except (ValueError, TypeError) as exc:
        # Same error for every failure cause: fail safe, reveal nothing.
        raise DecryptionError() from exc
