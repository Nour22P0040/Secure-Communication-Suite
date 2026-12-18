"""RSA public-key cryptosystem module (CSE461 Secure Communication Suite, module 2)."""

from __future__ import annotations

from typing import Optional, Union

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.PublicKey.RSA import RsaKey
from Crypto.Signature import pss

__all__ = [
    "KEY_SIZES",
    "DEFAULT_KEY_SIZE",
    "MIN_KEY_SIZE",
    "PUBLIC_EXPONENT",
    "MIN_PASSPHRASE_LENGTH",
    "RSACipherError",
    "InvalidRSAKeyError",
    "RSADecryptionError",
    "PrivateKeyLoadError",
    "generate_key_pair",
    "validate_key",
    "max_plaintext_size",
    "encrypt_message",
    "decrypt_message",
    "export_public_key",
    "export_private_key",
    "import_key",
    "public_key_fingerprint",
    "sign_message",
    "verify_signature",
]

KEY_SIZES = (2048, 3072)
DEFAULT_KEY_SIZE = 3072
MIN_KEY_SIZE = 2048
PUBLIC_EXPONENT = 65537
MIN_PASSPHRASE_LENGTH = 8
_PROTECTION = "scryptAndAES256-GCM"
_HASH = SHA256

BytesLike = Union[bytes, bytearray, memoryview]


class RSACipherError(Exception):
    """Base class for all errors raised by this module."""


class InvalidRSAKeyError(RSACipherError, ValueError):
    """Not an RSA key, too small, or a public key where a private key is required."""


class RSADecryptionError(RSACipherError):
    """OAEP decryption failed (wrong private key, wrong label, or modified ciphertext)."""

    def __init__(self, message: str = "RSA decryption failed") -> None:
        super().__init__(message)


class PrivateKeyLoadError(RSACipherError):
    """The private key could not be loaded (missing/wrong passphrase or corrupted data)."""

    def __init__(self, message: str = "Could not load private key: wrong passphrase or corrupted key") -> None:
        super().__init__(message)


def _to_bytes(data: Union[str, BytesLike], name: str) -> bytes:
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"{name} must be str or bytes, not {type(data).__name__}")


def generate_key_pair(bits: int = DEFAULT_KEY_SIZE) -> tuple[RsaKey, RsaKey]:
    """Generate a new key pair and return ``(private_key, public_key)``."""
    if bits not in KEY_SIZES or isinstance(bits, bool):
        raise InvalidRSAKeyError(f"Key size must be one of {KEY_SIZES} bits")
    private_key = RSA.generate(bits, e=PUBLIC_EXPONENT)
    return private_key, private_key.publickey()


def validate_key(key: object, require_private: bool = False) -> RsaKey:
    """Check that ``key`` is an RSA key of at least 2048 bits and return it."""
    if not isinstance(key, RsaKey):
        raise InvalidRSAKeyError(f"Expected an RSA key, not {type(key).__name__}")
    if key.size_in_bits() < MIN_KEY_SIZE:
        raise InvalidRSAKeyError(f"RSA key too small ({key.size_in_bits()} bits; minimum {MIN_KEY_SIZE})")
    if require_private and not key.has_private():
        raise InvalidRSAKeyError("A private key is required for this operation")
    return key


def max_plaintext_size(key: RsaKey) -> int:
    """Largest plaintext RSA-OAEP-SHA256 can encrypt: k - 2*hLen - 2 bytes."""
    return validate_key(key).size_in_bytes() - 2 * _HASH.digest_size - 2


def encrypt_message(public_key: RsaKey, plaintext: Union[str, BytesLike],
                    label: Union[str, BytesLike, None] = None) -> bytes:
    """Encrypt a short message with the recipient's public key (RSA-OAEP-SHA256)."""
    key = validate_key(public_key).publickey()
    data = _to_bytes(plaintext, "plaintext")
    limit = max_plaintext_size(key)
    if len(data) > limit:
        raise ValueError(f"Plaintext too long for RSA-OAEP ({len(data)} > {limit} bytes). "
                         "RSA is meant for short data such as session keys.")
    lbl = _to_bytes(label, "label") if label is not None else b""
    return PKCS1_OAEP.new(key, hashAlgo=_HASH, label=lbl).encrypt(data)


def decrypt_message(private_key: RsaKey, ciphertext: BytesLike,
                    label: Union[str, BytesLike, None] = None) -> bytes:
    """Decrypt RSA-OAEP-SHA256 with the private key."""
    key = validate_key(private_key, require_private=True)
    lbl = _to_bytes(label, "label") if label is not None else b""
    try:
        ct = bytes(ciphertext)
        if len(ct) != key.size_in_bytes():
            raise ValueError("wrong ciphertext length")
        return PKCS1_OAEP.new(key, hashAlgo=_HASH, label=lbl).decrypt(ct)
    except (ValueError, TypeError) as exc:
        # Same error for every cause: reveals nothing (no padding oracle).
        raise RSADecryptionError() from exc


def export_public_key(key: RsaKey) -> bytes:
    """Public key as PEM (``-----BEGIN PUBLIC KEY-----``)."""
    return validate_key(key).publickey().export_key(format="PEM")


def export_private_key(key: RsaKey, passphrase: Union[str, BytesLike]) -> bytes:
    """Private key as password-protected PKCS#8 PEM (``-----BEGIN ENCRYPTED PRIVATE KEY-----``)."""
    key = validate_key(key, require_private=True)
    pw = _to_bytes(passphrase, "passphrase")
    if len(pw) < MIN_PASSPHRASE_LENGTH:
        raise ValueError(f"Passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters")
    return key.export_key(format="PEM", pkcs=8, passphrase=pw, protection=_PROTECTION)


def import_key(data: Union[str, BytesLike],
               passphrase: Union[str, BytesLike, None] = None) -> RsaKey:
    """Load a PEM public key, or a password-protected PEM private key."""
    raw = _to_bytes(data, "data").strip()
    if not raw.startswith(b"-----BEGIN "):
        raise InvalidRSAKeyError("Not a PEM key")
    if b"PRIVATE KEY" in raw.split(b"\n", 1)[0]:
        if not raw.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
            raise InvalidRSAKeyError("Refusing to load an unencrypted private key")
        pw = _to_bytes(passphrase, "passphrase") if passphrase is not None else b""
        if not pw:
            raise PrivateKeyLoadError("A passphrase is required to load this private key")
        try:
            key = RSA.import_key(raw, passphrase=pw)
        except (ValueError, IndexError, TypeError) as exc:
            raise PrivateKeyLoadError() from exc
        return validate_key(key, require_private=True)
    try:
        key = RSA.import_key(raw)
    except (ValueError, IndexError, TypeError) as exc:
        raise InvalidRSAKeyError("Not a valid RSA public key") from exc
    if key.has_private():
        raise InvalidRSAKeyError("Refusing to load an unencrypted private key")
    return validate_key(key)


def public_key_fingerprint(key: RsaKey, short: bool = False) -> str:
    """SHA-256 fingerprint of the DER public key, e.g."""
    der = validate_key(key).publickey().export_key(format="DER")
    digest = SHA256.new(der).hexdigest()
    if short:
        digest = digest[:16]
    return ":".join(digest[i:i + 4] for i in range(0, len(digest), 4))


def sign_message(private_key: RsaKey, message: Union[str, BytesLike]) -> bytes:
    """Sign ``message`` with RSA-PSS (SHA-256)."""
    key = validate_key(private_key, require_private=True)
    return pss.new(key).sign(_HASH.new(_to_bytes(message, "message")))


def verify_signature(public_key: RsaKey, message: Union[str, BytesLike], signature: BytesLike) -> bool:
    """True if ``signature`` is a valid RSA-PSS (SHA-256) signature of ``message``, else False."""
    key = validate_key(public_key).publickey()
    try:
        pss.new(key).verify(_HASH.new(_to_bytes(message, "message")), bytes(signature))
        return True
    except (ValueError, TypeError):
        return False
