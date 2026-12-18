"""Wrapping and unwrapping AES session keys with RSA-OAEP (Key Management System)."""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from datetime import datetime

from Crypto.PublicKey.RSA import RsaKey

from crypto_modules import aes_cipher
from crypto_modules import rsa_cipher
from database.database import from_iso, to_iso
from crypto_modules.hashing import hash_message
from key_management.errors import KeySignatureError, KeyUnwrapError, UntrustedPublicKeyError
from key_management.key_generator import ALGORITHM

__all__ = [
    "WRAP_ALGORITHM",
    "DistributionPackage",
    "build_context",
    "distribute_session_key",
    "receive_session_key",
    "sign_session_key",
    "verify_session_key",
    "verify_public_key",
    "wrap_for_participants",
]

WRAP_ALGORITHM = "RSA-OAEP-SHA256"
_CONTEXT_PREFIX = "SCS-KMS-v1"
_SIGNATURE_PREFIX = b"SCS-KEYSIG-v1|"


def build_context(key_id: str, owner_id: str, recipient_id: str, algorithm: str) -> bytes:
    """The OAEP label binding a wrapped key to its session."""
    parts = (key_id, owner_id, recipient_id, algorithm)
    if any(not isinstance(p, str) or not p or "|" in p for p in parts):
        raise ValueError("Context fields must be non-empty strings without '|'")
    return "|".join((_CONTEXT_PREFIX,) + parts).encode("utf-8")


def distribute_session_key(session_key: bytes, recipient_public_key: RsaKey, context: bytes) -> bytes:
    """Wrap ``session_key`` for the holder of ``recipient_public_key`` (RSA-OAEP, label = context)."""
    key = aes_cipher.validate_key(session_key)
    return rsa_cipher.encrypt_message(recipient_public_key, key, label=context)


def receive_session_key(encrypted_key: bytes, recipient_private_key: RsaKey, context: bytes) -> bytes:
    """Unwrap a session key with the recipient's private key."""
    rsa_cipher.validate_key(recipient_private_key, require_private=True)
    try:
        key = rsa_cipher.decrypt_message(recipient_private_key, encrypted_key, label=context)
    except (rsa_cipher.RSADecryptionError, TypeError) as exc:
        raise KeyUnwrapError() from exc
    try:
        return aes_cipher.validate_key(key)
    except aes_cipher.InvalidKeyError as exc:
        raise KeyUnwrapError("Unwrapped data is not an AES-256 key") from exc


def _signed_data(session_key: bytes, context: bytes, signer_id: str) -> bytes:
    return _SIGNATURE_PREFIX + context + b"|" + signer_id.encode("utf-8") + b"|" + hash_message(session_key).encode()


def sign_session_key(session_key: bytes, context: bytes, signer_id: str, signer_private_key: RsaKey) -> bytes:
    """RSA-PSS signature proving which participant generated the key.

    OAEP alone does not show who wrapped a key: anyone can encrypt with a public key.
    """
    return rsa_cipher.sign_message(signer_private_key, _signed_data(session_key, context, signer_id))


def verify_session_key(session_key: bytes, context: bytes, signer_id: str, signer_public_key: RsaKey,
                       signature: bytes) -> None:
    """Raise KeySignatureError unless ``signer_id`` signed this key for this context."""
    if not rsa_cipher.verify_signature(signer_public_key, _signed_data(session_key, context, signer_id), signature):
        raise KeySignatureError()


def wrap_for_participants(session_key: bytes, key_id: str, owner_id: str, owner_public_key: RsaKey,
                          recipient_id: str, recipient_public_key: RsaKey) -> tuple[bytes, bytes]:
    """Wrap one session key for the recipient and for the owner."""
    context = build_context(key_id, owner_id, recipient_id, ALGORITHM)
    return (distribute_session_key(session_key, recipient_public_key, context),
            distribute_session_key(session_key, owner_public_key, context))


def verify_public_key(public_key: RsaKey, expected_fingerprint: str) -> None:
    """Raise UntrustedPublicKeyError unless the key's SHA-256 fingerprint matches."""
    def norm(fp: str) -> str:
        return "".join(ch for ch in fp.lower() if ch in "0123456789abcdef")

    actual = norm(rsa_cipher.public_key_fingerprint(public_key))
    if not isinstance(expected_fingerprint, str) or not hmac.compare_digest(actual, norm(expected_fingerprint)):
        raise UntrustedPublicKeyError()


@dataclass(frozen=True)
class DistributionPackage:
    """A wrapped session key as transmitted to the recipient."""

    key_id: str
    owner_id: str
    recipient_id: str
    algorithm: str
    expires_at: datetime
    encrypted_key: bytes
    signer_id: str
    signature: bytes

    @property
    def context(self) -> bytes:
        return build_context(self.key_id, self.owner_id, self.recipient_id, self.algorithm)

    def to_dict(self) -> dict[str, str]:
        return {
            "key_id": self.key_id,
            "owner_id": self.owner_id,
            "recipient_id": self.recipient_id,
            "algorithm": self.algorithm,
            "wrap": WRAP_ALGORITHM,
            "expires_at": to_iso(self.expires_at),
            "encrypted_key": aes_cipher.b64encode(self.encrypted_key),
            "signer_id": self.signer_id,
            "signature": aes_cipher.b64encode(self.signature),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "DistributionPackage":
        try:
            if data.get("wrap", WRAP_ALGORITHM) != WRAP_ALGORITHM:
                raise ValueError("unsupported wrap algorithm")
            return cls(key_id=str(data["key_id"]), owner_id=str(data["owner_id"]),
                       recipient_id=str(data["recipient_id"]), algorithm=str(data["algorithm"]),
                       expires_at=from_iso(data["expires_at"]),
                       encrypted_key=aes_cipher.b64decode(data["encrypted_key"]),
                       signer_id=str(data["signer_id"]), signature=aes_cipher.b64decode(data["signature"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise KeyUnwrapError("Malformed distribution package") from exc
