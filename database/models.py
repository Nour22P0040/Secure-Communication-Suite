"""Table definitions and row objects for the suite's SQLite database."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

SCHEMA_VERSION = 2

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    user_id                TEXT PRIMARY KEY,
    username               TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash          BLOB NOT NULL,   -- Argon2id(password, password_salt)
    password_salt          BLOB NOT NULL,
    kdf_params             TEXT NOT NULL,   -- Argon2id cost parameters (JSON), for both derivations
    public_key             TEXT NOT NULL,   -- PEM SubjectPublicKeyInfo
    public_key_fingerprint TEXT NOT NULL,   -- SHA-256 of the DER public key
    encrypted_private_key  BLOB NOT NULL,   -- AES-256-GCM(DER private key)
    private_key_salt       BLOB NOT NULL,   -- separate salt for the key-encryption key
    private_key_nonce      BLOB NOT NULL,
    private_key_tag        BLOB NOT NULL,
    role                   TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    created_at             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS session_keys (
    key_id              TEXT PRIMARY KEY,
    owner_id            TEXT NOT NULL REFERENCES users(user_id),
    recipient_id        TEXT NOT NULL REFERENCES users(user_id),
    encrypted_key       BLOB NOT NULL,      -- RSA-OAEP(recipient public key, session key)
    owner_encrypted_key BLOB NOT NULL,      -- RSA-OAEP(owner public key, session key)
    algorithm           TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    expires_at          TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN ('active', 'rotated', 'expired', 'revoked')),
    revoked_at          TEXT,
    revoked_by          TEXT REFERENCES users(user_id),
    revocation_reason   TEXT,
    replaces            TEXT REFERENCES session_keys(key_id),
    replaced_by         TEXT REFERENCES session_keys(key_id),
    signer_id           TEXT,               -- participant who generated the key
    signature           BLOB                -- RSA-PSS(signer private key, context and key hash)
);
CREATE INDEX IF NOT EXISTS idx_session_keys_owner ON session_keys(owner_id);
CREATE INDEX IF NOT EXISTS idx_session_keys_recipient ON session_keys(recipient_id);

CREATE TABLE IF NOT EXISTS login_attempts (
    username     TEXT PRIMARY KEY COLLATE NOCASE,  -- also unknown usernames (no enumeration)
    failed_count INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT
);

CREATE TABLE IF NOT EXISTS messages (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id   TEXT NOT NULL UNIQUE,
    key_id       TEXT NOT NULL REFERENCES session_keys(key_id),
    sender_id    TEXT NOT NULL REFERENCES users(user_id),
    recipient_id TEXT NOT NULL REFERENCES users(user_id),
    ciphertext   BLOB NOT NULL,     -- nonce || ciphertext || tag, AES-256-GCM under the session key
    created_at   TEXT NOT NULL,
    delivered_at TEXT,
    read_at      TEXT
);
CREATE INDEX IF NOT EXISTS idx_messages_recipient ON messages(recipient_id, delivered_at);

CREATE TABLE IF NOT EXISTS key_audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    key_id     TEXT,
    user_id    TEXT,
    action     TEXT NOT NULL,
    details    TEXT,
    created_at TEXT NOT NULL
);
"""

# Columns added after version 1: (table, column, type). Older databases are upgraded when opened.
ADDED_COLUMNS = (
    ("session_keys", "signer_id", "TEXT"),
    ("session_keys", "signature", "BLOB"),
    ("messages", "read_at", "TEXT"),
)


@dataclass(frozen=True)
class User:
    """A row of ``users``."""

    user_id: str
    username: str
    password_hash: bytes = field(repr=False)
    password_salt: bytes = field(repr=False)
    kdf_params: str = field(repr=False)
    public_key: str = field(repr=False)
    public_key_fingerprint: str
    encrypted_private_key: bytes = field(repr=False)
    private_key_salt: bytes = field(repr=False)
    private_key_nonce: bytes = field(repr=False)
    private_key_tag: bytes = field(repr=False)
    role: str
    created_at: datetime

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


@dataclass(frozen=True)
class SessionKeyRecord:
    """A row of ``session_keys``: metadata plus the wrapped (never raw) key copies."""

    key_id: str
    owner_id: str
    recipient_id: str
    encrypted_key: bytes = field(repr=False)
    owner_encrypted_key: bytes = field(repr=False)
    algorithm: str = "AES-256-GCM"
    created_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    status: str = "active"
    revoked_at: Optional[datetime] = None
    revoked_by: Optional[str] = None
    revocation_reason: Optional[str] = None
    replaces: Optional[str] = None
    replaced_by: Optional[str] = None
    signer_id: Optional[str] = None
    signature: bytes = field(default=b"", repr=False)

    def involves(self, user_id: str) -> bool:
        return user_id in (self.owner_id, self.recipient_id)
