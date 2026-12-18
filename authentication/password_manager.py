"""Password hashing, key derivation and private-key protection (Authentication module)."""

from __future__ import annotations

import hmac
import json
import re
from dataclasses import asdict, dataclass
from typing import NamedTuple

from argon2.low_level import Type, hash_secret_raw
from Crypto.PublicKey import RSA
from Crypto.PublicKey.RSA import RsaKey
from Crypto.Random import get_random_bytes

from crypto_modules import aes_cipher
from crypto_modules import rsa_cipher
from authentication.errors import PrivateKeyDecryptionError, ValidationError

__all__ = [
    "SALT_SIZE",
    "HASH_SIZE",
    "MIN_PASSWORD_LENGTH",
    "MAX_PASSWORD_LENGTH",
    "Argon2Params",
    "DEFAULT_PARAMS",
    "ProtectedPrivateKey",
    "generate_salt",
    "validate_username",
    "validate_password",
    "hash_password",
    "verify_password_hash",
    "derive_key",
    "encrypt_private_key",
    "decrypt_private_key",
]

SALT_SIZE = 16                                        # 128-bit salts (RFC 9106)
HASH_SIZE = 32                                        # 256-bit output: also the AES-256 key size
MIN_PASSWORD_LENGTH = rsa_cipher.MIN_PASSPHRASE_LENGTH  # 8, same rule as the RSA module
MAX_PASSWORD_LENGTH = 1024                            # bound the work an attacker can request
_USERNAME_RE = re.compile(r"[A-Za-z0-9_.-]{3,32}")
_PRIVATE_KEY_AAD = "SCS-private-key-v1|"


@dataclass(frozen=True)
class Argon2Params:
    """Argon2id cost parameters."""

    time_cost: int = 3
    memory_cost: int = 64 * 1024  # KiB
    parallelism: int = 4

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "Argon2Params":
        data = json.loads(text)
        return cls(int(data["time_cost"]), int(data["memory_cost"]), int(data["parallelism"]))


DEFAULT_PARAMS = Argon2Params()


class ProtectedPrivateKey(NamedTuple):
    """What is stored for the private key: everything except the password."""

    ciphertext: bytes
    salt: bytes
    nonce: bytes
    tag: bytes


def validate_username(username: object) -> str:
    """3-32 characters: letters, digits, ``_ ."""
    if not isinstance(username, str):
        raise ValidationError("Username must be text")
    if not _USERNAME_RE.fullmatch(username):
        raise ValidationError("Username must be 3-32 characters: letters, digits, '_', '.' or '-'")
    return username


def validate_password(password: object, username: str = "") -> str:
    """At least 8 and at most 1024 characters, not blank, not the username."""
    if not isinstance(password, str):
        raise ValidationError("Password must be text")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValidationError(f"Password must be at most {MAX_PASSWORD_LENGTH} characters")
    if not password.strip():
        raise ValidationError("Password must not be blank")
    if username and password.casefold() == username.casefold():
        raise ValidationError("Password must not be the same as the username")
    return password


def generate_salt() -> bytes:
    """New random salt from the OS CSPRNG."""
    return get_random_bytes(SALT_SIZE)


def _argon2id(password: str, salt: bytes, params: Argon2Params) -> bytes:
    if len(salt) != SALT_SIZE:
        raise ValueError(f"Salt must be {SALT_SIZE} bytes")
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=params.time_cost,
        memory_cost=params.memory_cost,
        parallelism=params.parallelism,
        hash_len=HASH_SIZE,
        type=Type.ID,
    )


def hash_password(password: str, salt: bytes, params: Argon2Params = DEFAULT_PARAMS) -> bytes:
    """Argon2id password hash (32 bytes) for storage."""
    return _argon2id(password, salt, params)


def verify_password_hash(password: str, salt: bytes, expected_hash: bytes,
                         params: Argon2Params = DEFAULT_PARAMS) -> bool:
    """Recompute the hash and compare in constant time."""
    return hmac.compare_digest(_argon2id(password, salt, params), expected_hash)


def derive_key(password: str, salt: bytes, params: Argon2Params = DEFAULT_PARAMS) -> bytes:
    """Argon2id key-encryption key (32 bytes = AES-256)."""
    return _argon2id(password, salt, params)


def encrypt_private_key(private_key: RsaKey, password: str, user_id: str,
                        params: Argon2Params = DEFAULT_PARAMS) -> ProtectedPrivateKey:
    """Encrypt an RSA private key under a password-derived key with AES-256-GCM."""
    rsa_cipher.validate_key(private_key, require_private=True)
    salt = generate_salt()
    kek = derive_key(password, salt, params)
    der = private_key.export_key(format="DER")
    enc = aes_cipher.encrypt_message(kek, der, aad=_PRIVATE_KEY_AAD + user_id)
    return ProtectedPrivateKey(ciphertext=enc.ciphertext, salt=salt, nonce=enc.nonce, tag=enc.tag)


def decrypt_private_key(protected: ProtectedPrivateKey, password: str, user_id: str,
                        params: Argon2Params = DEFAULT_PARAMS) -> RsaKey:
    """Inverse of :func:`encrypt_private_key`."""
    try:
        kek = derive_key(password, bytes(protected.salt), params)
        der = aes_cipher.decrypt_message(kek, protected.ciphertext, protected.nonce, protected.tag,
                                         aad=_PRIVATE_KEY_AAD + user_id)
        key = RSA.import_key(der)
        return rsa_cipher.validate_key(key, require_private=True)
    except (aes_cipher.DecryptionError, rsa_cipher.InvalidRSAKeyError, ValueError, IndexError, TypeError) as exc:
        raise PrivateKeyDecryptionError() from exc
