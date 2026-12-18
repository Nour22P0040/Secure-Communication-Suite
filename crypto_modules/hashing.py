"""SHA-256 hashing module (CSE461 Secure Communication Suite, module 3)."""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Callable, Optional, Union

__all__ = [
    "DIGEST_SIZE",
    "HEX_LENGTH",
    "CHUNK_SIZE",
    "hash_message",
    "verify_hash",
    "compare_hashes",
    "hash_file",
]

DIGEST_SIZE = 32        # 256-bit digest
HEX_LENGTH = 64         # 32 bytes as hexadecimal
CHUNK_SIZE = 64 * 1024  # 64 KiB per read: large files never load fully into memory

BytesLike = Union[bytes, bytearray, memoryview]
Progress = Callable[[int, int], None]
_HEX = frozenset("0123456789abcdef")


def _to_bytes(data: Union[str, BytesLike], name: str) -> bytes:
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"{name} must be str or bytes, not {type(data).__name__}")


def hash_message(message: Union[str, BytesLike]) -> str:
    """SHA-256 of ``message`` as 64 lowercase hex characters."""
    return hashlib.sha256(_to_bytes(message, "message")).hexdigest()


def _normalise_hash(value: object) -> Optional[str]:
    """Lowercase hex without whitespace, or None if it is not a valid SHA-256 hex digest."""
    if not isinstance(value, str):
        return None
    text = "".join(value.split()).lower()
    if len(text) != HEX_LENGTH or not set(text) <= _HEX:
        return None
    return text


def verify_hash(message: Union[str, BytesLike], original_hash: str) -> bool:
    """Return True if SHA-256(``message``) equals ``original_hash``, otherwise False."""
    return compare_hashes(hash_message(message), original_hash)


def compare_hashes(hash_a: str, hash_b: str) -> bool:
    """True if two SHA-256 hex digests are equal (case and whitespace ignored)."""
    a, b = _normalise_hash(hash_a), _normalise_hash(hash_b)
    if a is None or b is None:
        return False
    return hmac.compare_digest(a, b)


def hash_file(path: Union[str, os.PathLike], chunk_size: int = CHUNK_SIZE,
              progress: Optional[Progress] = None) -> str:
    """SHA-256 of a file's contents as hex, read in ``chunk_size`` blocks."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    h = hashlib.sha256()
    with open(path, "rb") as f:
        total = os.fstat(f.fileno()).st_size
        done = 0
        if progress:
            progress(0, total)
        while chunk := f.read(chunk_size):
            h.update(chunk)
            done += len(chunk)
            if progress:
                progress(done, total)
    return h.hexdigest()
