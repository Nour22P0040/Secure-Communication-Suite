"""User registration, login, logout and session checks (Authentication module)."""

from __future__ import annotations

import re
import sqlite3
import uuid
from datetime import timedelta
from typing import Optional

from Crypto.PublicKey.RSA import RsaKey

from crypto_modules import rsa_cipher
from authentication import password_manager as pm
from authentication.errors import (
    AccountLockedError,
    InvalidCredentialsError,
    NotAuthenticatedError,
    PrivateKeyDecryptionError,
    UserNotFoundError,
    UsernameTakenError,
    ValidationError,
)
from authentication.session_manager import Session, SessionManager
from database.database import Database, from_iso, to_iso, utc_now
from database.models import User

__all__ = [
    "AuthManager",
    "get_auth_manager",
    "set_auth_manager",
    "register_user",
    "login_user",
    "logout_user",
    "verify_password",
    "is_authenticated",
    "get_current_user",
]

ROLES = ("user", "admin")
MAX_FAILED_LOGINS = 5
LOCKOUT_DURATION = timedelta(minutes=5)
_USER_ID_RE = re.compile(r"[0-9a-f]{32}")


def _row_to_user(row: sqlite3.Row) -> User:
    return User(
        user_id=row["user_id"],
        username=row["username"],
        password_hash=bytes(row["password_hash"]),
        password_salt=bytes(row["password_salt"]),
        kdf_params=row["kdf_params"],
        public_key=row["public_key"],
        public_key_fingerprint=row["public_key_fingerprint"],
        encrypted_private_key=bytes(row["encrypted_private_key"]),
        private_key_salt=bytes(row["private_key_salt"]),
        private_key_nonce=bytes(row["private_key_nonce"]),
        private_key_tag=bytes(row["private_key_tag"]),
        role=row["role"],
        created_at=from_iso(row["created_at"]),
    )


class AuthManager:
    """Authentication service bound to one database and one session registry."""

    def __init__(self, db: Optional[Database] = None, sessions: Optional[SessionManager] = None,
                 rsa_bits: int = rsa_cipher.DEFAULT_KEY_SIZE,
                 kdf_params: pm.Argon2Params = pm.DEFAULT_PARAMS,
                 max_failed_logins: int = MAX_FAILED_LOGINS,
                 lockout_duration: timedelta = LOCKOUT_DURATION) -> None:
        self.db = db or Database()
        self.sessions = sessions or SessionManager()
        self.clock = self.sessions.clock
        self.rsa_bits = rsa_bits
        self.kdf_params = kdf_params
        self.max_failed_logins = max_failed_logins
        self.lockout_duration = lockout_duration
        # Used to spend the same Argon2 time on unknown usernames (no timing oracle).
        self._dummy_salt = pm.generate_salt()
        self._dummy_hash = pm.hash_password("dummy-password", self._dummy_salt, kdf_params)

    def register_user(self, username: str, password: str, role: str = "user") -> User:
        """Create a new user."""
        pm.validate_username(username)
        pm.validate_password(password, username)
        if role not in ROLES:
            raise ValidationError(f"Role must be one of {ROLES}")
        if self._find_row(username) is not None:  # fail fast before the slow key generation
            raise UsernameTakenError()

        user_id = uuid.uuid4().hex
        private_key, public_key = rsa_cipher.generate_key_pair(self.rsa_bits)
        protected = pm.encrypt_private_key(private_key, password, user_id, self.kdf_params)
        del private_key  # only the encrypted copy leaves this function
        return self._store_user(user_id, username, password, public_key, protected, role)

    def register_user_with_keys(self, user_id: str, username: str, password: str, public_key: RsaKey,
                                protected: pm.ProtectedPrivateKey) -> User:
        """Register a user whose key pair was generated and encrypted by the client."""
        pm.validate_username(username)
        pm.validate_password(password, username)
        if not isinstance(user_id, str) or not _USER_ID_RE.fullmatch(user_id):
            raise ValidationError("Invalid user ID")
        rsa_cipher.validate_key(public_key)
        if public_key.has_private():
            raise ValidationError("Only the public key may be sent to the server")
        if len(protected.salt) != pm.SALT_SIZE or len(protected.nonce) != 12 or len(protected.tag) != 16 \
                or not protected.ciphertext:
            raise ValidationError("Malformed encrypted private key")
        if self._find_row(username) is not None:
            raise UsernameTakenError()
        try:
            return self._store_user(user_id, username, password, public_key, protected, "user")
        except sqlite3.IntegrityError as exc:  # user ID collision
            raise ValidationError("User ID already in use") from exc

    def _store_user(self, user_id: str, username: str, password: str, public_key: RsaKey,
                    protected: pm.ProtectedPrivateKey, role: str) -> User:
        password_salt = pm.generate_salt()
        password_hash = pm.hash_password(password, password_salt, self.kdf_params)
        try:
            with self.db.transaction() as conn:
                conn.execute(
                    """INSERT INTO users (user_id, username, password_hash, password_salt, kdf_params,
                           public_key, public_key_fingerprint, encrypted_private_key, private_key_salt,
                           private_key_nonce, private_key_tag, role, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (user_id, username, password_hash, password_salt, self.kdf_params.to_json(),
                     rsa_cipher.export_public_key(public_key).decode("ascii"),
                     rsa_cipher.public_key_fingerprint(public_key),
                     protected.ciphertext, protected.salt, protected.nonce, protected.tag,
                     role, to_iso(utc_now())),
                )
        except sqlite3.IntegrityError as exc:  # lost a race with another registration
            if self.db.query_one("SELECT 1 FROM users WHERE username = ?", (username,)) is not None:
                raise UsernameTakenError() from exc
            raise
        return self.get_user(user_id=user_id)

    def verify_password(self, username: str, password: str) -> bool:
        """True if the username exists and the password is correct."""
        try:
            self.check_credentials(username, password)
            return True
        except InvalidCredentialsError:
            return False

    def login_user(self, username: str, password: str) -> Session:
        """Verify credentials, unlock the private key and start a session."""
        user = self.check_credentials(username, password)
        protected = pm.ProtectedPrivateKey(user.encrypted_private_key, user.private_key_salt,
                                           user.private_key_nonce, user.private_key_tag)
        private_key = pm.decrypt_private_key(protected, password, user.user_id,
                                             pm.Argon2Params.from_json(user.kdf_params))
        try:
            public_key = rsa_cipher.import_key(user.public_key)
        except rsa_cipher.RSACipherError as exc:
            raise PrivateKeyDecryptionError("The stored public key is corrupted") from exc
        if public_key.n != private_key.n or public_key.e != private_key.e:
            raise PrivateKeyDecryptionError("The stored private key does not match the public key")
        return self.start_session(user, private_key)

    def start_session(self, user: User, private_key: Optional[RsaKey] = None) -> Session:
        """Open a session for a verified user."""
        return self.sessions.create(user.user_id, user.username, user.role, private_key)

    def check_credentials(self, username: object, password: object) -> User:
        """Verify a password (with lockout)."""
        if not isinstance(username, str) or not isinstance(password, str) or not password \
                or len(password) > pm.MAX_PASSWORD_LENGTH or not 0 < len(username) <= 64:
            raise InvalidCredentialsError()
        self._check_lock(username)
        row = self._find_row(username)
        if row is None:
            pm.verify_password_hash(password, self._dummy_salt, self._dummy_hash, self.kdf_params)
            self._record_failure(username)
            raise InvalidCredentialsError()
        user = _row_to_user(row)
        if not pm.verify_password_hash(password, user.password_salt, user.password_hash,
                                       pm.Argon2Params.from_json(user.kdf_params)):
            self._record_failure(username)
            raise InvalidCredentialsError()
        self._clear_failures(username)
        return user

    def _check_lock(self, username: str) -> None:
        row = self.db.query_one("SELECT locked_until FROM login_attempts WHERE username = ?", (username,))
        if row is not None and row["locked_until"] is not None and self.clock() < from_iso(row["locked_until"]):
            raise AccountLockedError()

    def _record_failure(self, username: str) -> None:
        with self.db.transaction() as conn:
            row = conn.execute("SELECT failed_count, locked_until FROM login_attempts WHERE username = ?",
                               (username,)).fetchone()
            count = 1 if row is None or row["locked_until"] is not None else row["failed_count"] + 1
            locked_until = to_iso(self.clock() + self.lockout_duration) if count >= self.max_failed_logins else None
            conn.execute("""INSERT INTO login_attempts (username, failed_count, locked_until) VALUES (?, ?, ?)
                            ON CONFLICT(username) DO UPDATE SET failed_count = excluded.failed_count,
                                                                locked_until = excluded.locked_until""",
                         (username, count, locked_until))

    def _clear_failures(self, username: str) -> None:
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM login_attempts WHERE username = ?", (username,))

    def logout_user(self, session: Session) -> bool:
        """End the session and drop its private key."""
        return self.sessions.terminate(session)

    def is_authenticated(self, session: object) -> bool:
        return self.sessions.is_valid(session)

    def require_authenticated(self, session: object) -> Session:
        """Return the live session or raise NotAuthenticatedError."""
        return self.sessions.validate(session)

    def get_current_user(self, session: object) -> User:
        """The logged-in user's record."""
        live = self.require_authenticated(session)
        try:
            return self.get_user(user_id=live.user_id)
        except UserNotFoundError as exc:
            self.sessions.terminate(live)
            raise NotAuthenticatedError() from exc

    def _find_row(self, username: str) -> Optional[sqlite3.Row]:
        return self.db.query_one("SELECT * FROM users WHERE username = ?", (username,))

    def get_user(self, *, user_id: Optional[str] = None, username: Optional[str] = None) -> User:
        """Look a user up by ID or username."""
        if (user_id is None) == (username is None):
            raise ValueError("Give exactly one of user_id or username")
        if user_id is not None:
            row = self.db.query_one("SELECT * FROM users WHERE user_id = ?", (user_id,))
        else:
            row = self._find_row(username)
        if row is None:
            raise UserNotFoundError()
        return _row_to_user(row)

    def get_public_key(self, *, user_id: Optional[str] = None, username: Optional[str] = None) -> RsaKey:
        """A user's registered RSA public key, checked against its stored fingerprint."""
        user = self.get_user(user_id=user_id, username=username)
        key = rsa_cipher.import_key(user.public_key)
        if rsa_cipher.public_key_fingerprint(key) != user.public_key_fingerprint:
            raise rsa_cipher.InvalidRSAKeyError("Stored public key does not match its fingerprint")
        return key


_default: Optional[AuthManager] = None


def get_auth_manager() -> AuthManager:
    """The default AuthManager (database ``scs.db``), created on first use."""
    global _default
    if _default is None:
        _default = AuthManager()
    return _default


def set_auth_manager(manager: Optional[AuthManager]) -> None:
    global _default
    _default = manager


def register_user(username: str, password: str) -> User:
    return get_auth_manager().register_user(username, password)


def login_user(username: str, password: str) -> Session:
    return get_auth_manager().login_user(username, password)


def logout_user(session: Session) -> bool:
    return get_auth_manager().logout_user(session)


def verify_password(username: str, password: str) -> bool:
    return get_auth_manager().verify_password(username, password)


def is_authenticated(session: object) -> bool:
    return get_auth_manager().is_authenticated(session)


def get_current_user(session: object) -> User:
    return get_auth_manager().get_current_user(session)
