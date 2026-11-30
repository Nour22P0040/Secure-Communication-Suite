"""AES-256-GCM block cipher module (CSE461 Secure Communication Suite, module 1).

Every call to :func:`encrypt_message` builds a brand-new GCM cipher object with a
fresh random 96-bit nonce. A cipher object is never reused, which fixes the flaw
in the course skeleton (one ``AES.MODE_EAX`` object shared by many messages).

Wire format used by the later modules (key manager, protocol, networking)::

    nonce (12 bytes) || ciphertext (n bytes) || tag (16 bytes)

All decryption failures (wrong key, modified ciphertext/nonce/tag/AAD, malformed
input) raise one generic :class:`DecryptionError`, so callers cannot tell the
reasons apart and nothing secret is leaked through error messages.
"""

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
    """Authentication failed. The message must be treated as invalid."""

    def __init__(self, message: str = "Decryption failed: message is not authentic") -> None:
        super().__init__(message)


class EncryptedMessage(NamedTuple):
    """Result of :func:`encrypt_message`.

    It is a tuple, so it can be unpacked directly:
    ``ciphertext, nonce, tag = encrypt_message(key, b"hi")``.
    """

    ciphertext: bytes
    nonce: bytes
    tag: bytes

    def to_bytes(self) -> bytes:
        """Serialise as ``nonce || ciphertext || tag``."""
        return self.nonce + self.ciphertext + self.tag

    @classmethod
    def from_bytes(cls, data: BytesLike) -> "EncryptedMessage":
        """Parse ``nonce || ciphertext || tag``. Raises DecryptionError if too short."""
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
        """Inverse of :meth:`to_dict`. Raises DecryptionError on bad input."""
        try:
            return cls(
                ciphertext=b64decode(data["ciphertext"]),
                nonce=b64decode(data["nonce"]),
                tag=b64decode(data["tag"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise DecryptionError("Malformed encrypted message") from exc


# --------------------------------------------------------------------------- keys

def generate_key() -> bytes:
    """Return a new random 256-bit AES key from the OS CSPRNG."""
    return get_random_bytes(KEY_SIZE)


def validate_key(key: object) -> bytes:
    """Check that ``key`` is a 32-byte bytes-like object and return it as ``bytes``.

    Raises InvalidKeyError otherwise. AES-128/192 keys are rejected on purpose:
    the suite uses AES-256 only. The error message never contains the key.
    """
    if not isinstance(key, (bytes, bytearray, memoryview)):
        raise InvalidKeyError(f"AES key must be bytes, not {type(key).__name__}")
    key = bytes(key)
    if len(key) != KEY_SIZE:
        raise InvalidKeyError(f"AES key must be {KEY_SIZE} bytes (got {len(key)})")
    return key


def key_fingerprint(key: BytesLike) -> str:
    """Short public identifier for a key, e.g. ``"3f9a-1c2e"``.

    It is the first 4 bytes of SHA-256(key), so two people can check that they
    hold the same key without revealing it. The key cannot be recovered from
    it. This is the same idea as a "key check value".
    """
    digest = SHA256.new(validate_key(key)).hexdigest()
    return f"{digest[:4]}-{digest[4:8]}"


# ------------------------------------------------------------------------- helpers

def _to_bytes(data: Union[str, BytesLike], name: str) -> bytes:
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"{name} must be str or bytes, not {type(data).__name__}")


def new_gcm_cipher(key: BytesLike, nonce: BytesLike | None = None):
    """Create a fresh GCM cipher object.

    If ``nonce`` is None, a new random 96-bit nonce is generated. Used by
    file_encryption.py for streaming. Every cipher object must be used for one
    message only.
    """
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
    """Strict Base64 decode. Whitespace is ignored and invalid characters raise ValueError."""
    if isinstance(text, str):
        text = "".join(text.split()).encode("ascii", errors="strict")
    try:
        return base64.b64decode(bytes(text), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid Base64 data") from exc


# ------------------------------------------------------------------ encrypt/decrypt

def encrypt_message(
    key: BytesLike,
    plaintext: Union[str, BytesLike],
    aad: Union[str, BytesLike, None] = None,
) -> EncryptedMessage:
    """Encrypt ``plaintext`` (any length) with AES-256-GCM.

    ``str`` input is UTF-8 encoded. ``aad`` (associated data) is authenticated
    but not encrypted, for example a message header with sender, recipient and
    sequence number. The same AAD must be given to :func:`decrypt_message`.

    A fresh cipher object and random nonce are created on every call. With
    random 96-bit nonces, one key should encrypt fewer than 2**32 messages.
    """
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
    """Decrypt and verify an AES-256-GCM message and return the plaintext bytes.

    Raises DecryptionError if the key is wrong, or if the ciphertext, nonce, tag
    or AAD were changed. No plaintext is returned unless the tag is valid (the
    tag check inside PyCryptodome is constant-time).

    Raises InvalidKeyError if ``key`` itself is not a valid AES-256 key, because
    that is a programming error and not an attack.

    ``decrypt_message(key, *encrypt_message(key, data))`` round-trips.
    """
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
