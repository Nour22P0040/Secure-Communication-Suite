"""Key Management System coordinator."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable, Optional, Union

from Crypto.PublicKey.RSA import RsaKey

import re

from crypto_modules import aes_cipher
from crypto_modules import rsa_cipher
from authentication.auth import AuthManager
from authentication.errors import UserNotFoundError
from authentication.session_manager import Session
from database.database import utc_now
from database.models import SessionKeyRecord, User
from key_management import key_distribution as kd
from key_management.errors import (
    KeyAccessDeniedError,
    KeyExpiredError,
    KeyInactiveError,
    KeyNotFoundError,
    KeyRevokedError,
    KeyRotatedError,
    KeySignatureError,
    UntrustedPublicKeyError,
)
from key_management.key_generator import ALGORITHM, generate_key_id, generate_session_key
from key_management.key_storage import KeyStorage

__all__ = ["KeyManager", "KeyStatus", "DEFAULT_KEY_LIFETIME", "MAX_KEY_LIFETIME"]

DEFAULT_KEY_LIFETIME = timedelta(hours=1)
MAX_KEY_LIFETIME = timedelta(days=7)
MAX_REASON_LENGTH = 200
_MESSAGE_AAD = "SCS-MSG-v1|"
_KEY_ID_RE = re.compile(r"[0-9a-f]{32}")
Clock = Callable[[], datetime]


@dataclass(frozen=True)
class KeyStatus:
    """Public metadata about a session key (no key material)."""

    key_id: str
    status: str
    owner_id: str
    recipient_id: str
    algorithm: str
    created_at: datetime
    expires_at: datetime
    revoked_at: Optional[datetime]
    revocation_reason: Optional[str]
    replaces: Optional[str]
    replaced_by: Optional[str]

    @property
    def usable_for_encryption(self) -> bool:
        return self.status == "active"

    @property
    def usable_for_decryption(self) -> bool:
        return self.status in ("active", "rotated", "expired")


class KeyManager:
    """Coordinates session-key generation, distribution, storage, rotation and revocation."""

    def __init__(self, auth: AuthManager, storage: Optional[KeyStorage] = None,
                 default_lifetime: timedelta = DEFAULT_KEY_LIFETIME, clock: Clock = utc_now) -> None:
        self.auth = auth
        self.storage = storage or KeyStorage(auth.db)
        self.default_lifetime = default_lifetime
        self.clock = clock

    def get_public_key(self, user: Union[str, User], expected_fingerprint: Optional[str] = None) -> RsaKey:
        """Registered public key of ``user`` (a username or User), verified."""
        record = user if isinstance(user, User) else self.auth.get_user(username=user)
        try:
            key = rsa_cipher.import_key(record.public_key)
        except rsa_cipher.RSACipherError as exc:
            raise UntrustedPublicKeyError("Registered public key is invalid") from exc
        kd.verify_public_key(key, record.public_key_fingerprint)
        if expected_fingerprint is not None:
            kd.verify_public_key(key, expected_fingerprint)
        return key

    def create_session(self, session: Session, recipient: str, lifetime: Optional[timedelta] = None,
                       recipient_fingerprint: Optional[str] = None) -> tuple[SessionKeyRecord, bytes]:
        """Alice (the logged-in user) starts a secure session with ``recipient`` (a username)."""
        live = self.auth.require_authenticated(session)
        self._check_lifetime(lifetime)
        owner = self.auth.get_user(user_id=live.user_id)
        try:
            peer = self.auth.get_user(username=recipient)
        except UserNotFoundError as exc:
            raise UserNotFoundError(f"Recipient {recipient!r} is not registered") from exc
        recipient_key = self.get_public_key(peer, recipient_fingerprint)
        key_id = generate_key_id()
        session_key = generate_session_key()
        enc_r, enc_o = kd.wrap_for_participants(session_key, key_id, owner.user_id, self.get_public_key(owner),
                                                peer.user_id, recipient_key)
        signature = self._sign(live, session_key, key_id, owner.user_id, peer.user_id)
        record = self.store_wrapped_key(live, key_id, peer.user_id, enc_r, enc_o, signature, lifetime)
        return record, session_key

    def store_wrapped_key(self, session: Session, key_id: str, recipient_id: str, encrypted_key: bytes,
                          owner_encrypted_key: bytes, signature: bytes,
                          lifetime: Optional[timedelta] = None) -> SessionKeyRecord:
        """Store a session key that the logged-in user (the owner) already wrapped."""
        live = self.auth.require_authenticated(session)
        self._check_lifetime(lifetime)
        record = self._new_record(live.user_id, key_id, recipient_id, encrypted_key, owner_encrypted_key,
                                  lifetime, live.user_id, signature)
        self.storage.store_session_key(record)
        return record

    def store_session_key(self, record: SessionKeyRecord) -> None:
        """Store a wrapped key (transactional)."""
        self.storage.store_session_key(record)

    def _check_lifetime(self, lifetime: Optional[timedelta]) -> timedelta:
        lifetime = self.default_lifetime if lifetime is None else lifetime
        if not isinstance(lifetime, timedelta) or not timedelta(0) < lifetime <= MAX_KEY_LIFETIME:
            raise ValueError(f"Key lifetime must be between 0 and {MAX_KEY_LIFETIME}")
        return lifetime

    def _new_record(self, owner_id: str, key_id: str, recipient_id: str, encrypted_key: bytes,
                    owner_encrypted_key: bytes, lifetime: Optional[timedelta],
                    signer_id: str, signature: bytes, replaces: Optional[str] = None) -> SessionKeyRecord:
        if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
            raise ValueError("Key ID must be 32 lowercase hex digits")
        owner = self.auth.get_user(user_id=owner_id)
        peer = self.auth.get_user(user_id=recipient_id)
        for wrapped, user in ((encrypted_key, peer), (owner_encrypted_key, owner)):
            if not isinstance(wrapped, (bytes, bytearray)) or \
                    len(wrapped) != self.get_public_key(user).size_in_bytes():
                raise ValueError("Wrapped key has the wrong size for the participant's RSA key")
        signer = owner if signer_id == owner.user_id else peer
        if not isinstance(signature, (bytes, bytearray)) or \
                len(signature) != self.get_public_key(signer).size_in_bytes():
            raise ValueError("The session key must be signed by the participant who created it")
        now = self.clock()
        return SessionKeyRecord(key_id=key_id, owner_id=owner.user_id, recipient_id=peer.user_id,
                                encrypted_key=bytes(encrypted_key), owner_encrypted_key=bytes(owner_encrypted_key),
                                algorithm=ALGORITHM, created_at=now, expires_at=now + self._check_lifetime(lifetime),
                                status="active", replaces=replaces, signer_id=signer.user_id,
                                signature=bytes(signature))

    def distribute_session_key(self, session: Session, key_id: str) -> kd.DistributionPackage:
        """The package the owner sends to the recipient: metadata + key wrapped with the recipient's public key."""
        live = self.auth.require_authenticated(session)
        record = self._authorised_record(live, key_id)
        if record.owner_id != live.user_id:
            self._deny(live, key_id, "distribute")
        self._require_status(record, purpose="encrypt")
        self.storage.log(None, key_id, live.user_id, "distribute", f"to={record.recipient_id}")
        return kd.DistributionPackage(key_id=record.key_id, owner_id=record.owner_id,
                                      recipient_id=record.recipient_id, algorithm=record.algorithm,
                                      expires_at=record.expires_at, encrypted_key=record.encrypted_key,
                                      signer_id=record.signer_id or "", signature=record.signature)

    def receive_session_key(self, session: Session, package: kd.DistributionPackage) -> bytes:
        """Bob (the logged-in recipient) unwraps a received package with his private key."""
        live = self.auth.require_authenticated(session)
        record = self._authorised_record(live, package.key_id)
        if record.recipient_id != live.user_id:
            self._deny(live, package.key_id, "receive")
        if (package.owner_id, package.recipient_id, package.algorithm, package.signer_id) != \
                (record.owner_id, record.recipient_id, record.algorithm, record.signer_id):
            self._deny(live, package.key_id, "receive", "package metadata does not match record")
        self._require_status(record, purpose="encrypt")
        key = kd.receive_session_key(package.encrypted_key, live.private_key, self._context(record))
        self._verify(record, key, package.signature)
        self.storage.log(None, record.key_id, live.user_id, "receive")
        return key

    def retrieve_session_key(self, session: Session, key_id: str, purpose: str = "encrypt") -> bytes:
        """Unwrap a stored session key for its owner or recipient."""
        live = self.auth.require_authenticated(session)
        record, wrapped = self.get_wrapped_key(live, key_id, purpose)
        key = kd.receive_session_key(wrapped, live.private_key, self._context(record))
        self._verify(record, key, record.signature)
        return key

    def get_wrapped_key(self, session: Session, key_id: str,
                        purpose: str = "encrypt") -> tuple[SessionKeyRecord, bytes]:
        """The record and the copy of the key wrapped for the caller, after all access checks."""
        if purpose not in ("encrypt", "decrypt"):
            raise ValueError("purpose must be 'encrypt' or 'decrypt'")
        live = self.auth.require_authenticated(session)
        record = self.authorize_key_use(live, key_id, purpose)
        wrapped = record.owner_encrypted_key if live.user_id == record.owner_id else record.encrypted_key
        self.storage.log(None, key_id, live.user_id, "retrieve", f"purpose={purpose}")
        return record, wrapped

    def authorize_key_use(self, session: Session, key_id: str, purpose: str) -> SessionKeyRecord:
        """Check that the caller is a participant and the key's status allows ``purpose``; return the record."""
        live = self.auth.require_authenticated(session)
        record = self._authorised_record(live, key_id)
        self._require_status(record, purpose)
        return record

    def check_key_status(self, session: Session, key_id: str) -> KeyStatus:
        """Current status of a key (expiry applied)."""
        live = self.auth.require_authenticated(session)
        return self._to_status(self._authorised_record(live, key_id, allow_admin=True))

    def list_keys(self, session: Session) -> list[KeyStatus]:
        """Status of every key the logged-in user owns or receives, newest first."""
        live = self.auth.require_authenticated(session)
        return [self._to_status(self._apply_expiry(r)) for r in self.storage.list_keys_for_user(live.user_id)]

    def rotate_session_key(self, session: Session, key_id: str,
                           lifetime: Optional[timedelta] = None) -> tuple[SessionKeyRecord, bytes]:
        """Replace a key with a new one for the same two users (generated and wrapped here)."""
        live = self.auth.require_authenticated(session)
        old = self._authorised_record(live, key_id)
        self._check_rotatable(old)
        owner = self.auth.get_user(user_id=old.owner_id)
        peer = self.auth.get_user(user_id=old.recipient_id)
        new_id = generate_key_id()
        new_key = generate_session_key()
        enc_r, enc_o = kd.wrap_for_participants(new_key, new_id, owner.user_id, self.get_public_key(owner),
                                                peer.user_id, self.get_public_key(peer))
        signature = self._sign(live, new_key, new_id, owner.user_id, peer.user_id)
        return self.rotate_wrapped_key(live, key_id, new_id, enc_r, enc_o, signature, lifetime), new_key

    def rotate_wrapped_key(self, session: Session, key_id: str, new_key_id: str, encrypted_key: bytes,
                           owner_encrypted_key: bytes, signature: bytes,
                           lifetime: Optional[timedelta] = None) -> SessionKeyRecord:
        """Replace ``key_id`` with an already-wrapped new key for the same two users."""
        live = self.auth.require_authenticated(session)
        old = self._authorised_record(live, key_id)
        self._check_rotatable(old)
        new = self._new_record(old.owner_id, new_key_id, old.recipient_id, encrypted_key, owner_encrypted_key,
                               lifetime, live.user_id, signature, replaces=old.key_id)
        with self.storage.db.transaction() as conn:
            current = self.storage.get_session_key(key_id, conn)  # re-read under the write lock
            self._check_rotatable(current)
            self.storage.store_session_key(new, conn)
            self.storage.set_status(conn, key_id, "rotated", replaced_by=new.key_id)
            self.storage.log(conn, key_id, live.user_id, "rotate", f"replaced_by={new.key_id}")
        return new

    @staticmethod
    def _check_rotatable(record: SessionKeyRecord) -> None:
        if record.status == "revoked":
            raise KeyRevokedError()
        if record.status == "rotated":
            raise KeyRotatedError(f"Session key already rotated (replacement {record.replaced_by})")

    def revoke_session_key(self, session: Session, key_id: str, reason: str = "unspecified") -> KeyStatus:
        """Revoke a key (owner, recipient or administrator)."""
        live = self.auth.require_authenticated(session)
        if not isinstance(reason, str) or not reason.strip() or len(reason) > MAX_REASON_LENGTH:
            raise ValueError(f"Reason must be 1-{MAX_REASON_LENGTH} characters")
        record = self._authorised_record(live, key_id, allow_admin=True)
        if record.status == "revoked":
            raise KeyRevokedError("Session key is already revoked")
        with self.storage.db.transaction() as conn:
            if not self.storage.revoke(conn, key_id, live.user_id, reason.strip(), self.clock()):
                raise KeyRevokedError("Session key is already revoked")
        return self._to_status(self.storage.get_session_key(key_id))

    def encrypt_message(self, session: Session, key_id: str,
                        plaintext: Union[str, bytes]) -> aes_cipher.EncryptedMessage:
        """Encrypt with the session key via the AES module (fresh nonce each call, key ID as AAD)."""
        key = self.retrieve_session_key(session, key_id, purpose="encrypt")
        return aes_cipher.encrypt_message(key, plaintext, aad=_MESSAGE_AAD + key_id)

    def decrypt_message(self, session: Session, key_id: str, message: aes_cipher.EncryptedMessage) -> bytes:
        """Decrypt a message sent under ``key_id`` (works for rotated/expired keys, not revoked ones)."""
        key = self.retrieve_session_key(session, key_id, purpose="decrypt")
        return aes_cipher.decrypt_message(key, message.ciphertext, message.nonce, message.tag,
                                          aad=_MESSAGE_AAD + key_id)

    @staticmethod
    def _sign(live: Session, key: bytes, key_id: str, owner_id: str, recipient_id: str) -> bytes:
        context = kd.build_context(key_id, owner_id, recipient_id, ALGORITHM)
        return kd.sign_session_key(key, context, live.user_id, live.private_key)

    def _verify(self, record: SessionKeyRecord, key: bytes, signature: bytes) -> None:
        if not record.signer_id or not record.involves(record.signer_id):
            raise KeySignatureError()
        signer_key = self.get_public_key(self.auth.get_user(user_id=record.signer_id))
        kd.verify_session_key(key, self._context(record), record.signer_id, signer_key, signature)

    @staticmethod
    def _context(record: SessionKeyRecord) -> bytes:
        return kd.build_context(record.key_id, record.owner_id, record.recipient_id, record.algorithm)

    def _deny(self, live: Session, key_id: str, action: str, details: str = "") -> None:
        self.storage.log(None, key_id, live.user_id, f"denied:{action}", details)
        raise KeyAccessDeniedError()

    def _authorised_record(self, live: Session, key_id: str, allow_admin: bool = False) -> SessionKeyRecord:
        """Fetch the record and check the user is a participant (or admin when allowed)."""
        if not isinstance(key_id, str) or not key_id:
            raise KeyNotFoundError()
        try:
            record = self.storage.get_session_key(key_id)
        except KeyNotFoundError:
            self.storage.log(None, None, live.user_id, "denied:unknown-key")
            raise
        if not record.involves(live.user_id) and not (allow_admin and live.role == "admin"):
            self._deny(live, key_id, "access")
        return self._apply_expiry(record)

    def _apply_expiry(self, record: SessionKeyRecord) -> SessionKeyRecord:
        """Mark an active key as expired in the database once its time is up."""
        if record.status == "active" and self.clock() >= record.expires_at:
            with self.storage.db.transaction() as conn:
                if self.storage.set_status(conn, record.key_id, "expired", only_if="active"):
                    self.storage.log(conn, record.key_id, None, "expire")
            return self.storage.get_session_key(record.key_id)
        return record

    @staticmethod
    def _require_status(record: SessionKeyRecord, purpose: str) -> None:
        if record.status == "revoked":
            raise KeyRevokedError()
        if purpose == "decrypt" and record.status in ("active", "rotated", "expired"):
            return
        if record.status == "expired":
            raise KeyExpiredError()
        if record.status == "rotated":
            raise KeyRotatedError(f"Session key was rotated; use {record.replaced_by}")
        if record.status != "active":
            raise KeyInactiveError(f"Session key is {record.status}")

    @staticmethod
    def _to_status(record: SessionKeyRecord) -> KeyStatus:
        return KeyStatus(key_id=record.key_id, status=record.status, owner_id=record.owner_id,
                         recipient_id=record.recipient_id, algorithm=record.algorithm,
                         created_at=record.created_at, expires_at=record.expires_at,
                         revoked_at=record.revoked_at, revocation_reason=record.revocation_reason,
                         replaces=record.replaces, replaced_by=record.replaced_by)
