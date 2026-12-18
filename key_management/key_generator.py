"""Session-key generation (Key Management System)."""

from __future__ import annotations

import uuid

from crypto_modules import aes_cipher

__all__ = ["ALGORITHM", "KEY_SIZE", "KEY_BITS", "generate_session_key", "generate_key_id"]

ALGORITHM = "AES-256-GCM"
KEY_SIZE = aes_cipher.KEY_SIZE  # 32 bytes
KEY_BITS = KEY_SIZE * 8         # 256


def generate_session_key() -> bytes:
    """New random 256-bit AES session key."""
    return aes_cipher.generate_key()


def generate_key_id() -> str:
    """Unique, non-secret key identifier (128-bit random UUID, hex)."""
    return uuid.uuid4().hex
