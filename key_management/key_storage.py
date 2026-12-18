"""Persistence of wrapped session keys and the audit log (Key Management System)."""

from __future__ import annotations

import sqlite3
from datetime import datetime
from typing import Optional

from database.database import Database, from_iso, to_iso, utc_now
from database.models import SessionKeyRecord
from key_management.errors import KeyNotFoundError

__all__ = ["KeyStorage", "STATUSES"]

STATUSES = ("active", "rotated", "expired", "revoked")


def _row_to_record(row: sqlite3.Row) -> SessionKeyRecord:
    return SessionKeyRecord(
        key_id=row["key_id"],
        owner_id=row["owner_id"],
        recipient_id=row["recipient_id"],
        encrypted_key=bytes(row["encrypted_key"]),
        owner_encrypted_key=bytes(row["owner_encrypted_key"]),
        algorithm=row["algorithm"],
        created_at=from_iso(row["created_at"]),
        expires_at=from_iso(row["expires_at"]),
        status=row["status"],
        revoked_at=from_iso(row["revoked_at"]),
        revoked_by=row["revoked_by"],
        revocation_reason=row["revocation_reason"],
        replaces=row["replaces"],
        replaced_by=row["replaced_by"],
        signer_id=row["signer_id"],
        signature=bytes(row["signature"] or b""),
    )


class KeyStorage:
    """CRUD for ``session_keys`` and ``key_audit_log``."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def store_session_key(self, record: SessionKeyRecord, conn: Optional[sqlite3.Connection] = None) -> None:
        """Insert a new wrapped key."""
        if conn is None:
            with self.db.transaction() as c:
                return self.store_session_key(record, c)
        conn.execute(
            """INSERT INTO session_keys (key_id, owner_id, recipient_id, encrypted_key, owner_encrypted_key,
                   algorithm, created_at, expires_at, status, replaces, signer_id, signature)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (record.key_id, record.owner_id, record.recipient_id, record.encrypted_key,
             record.owner_encrypted_key, record.algorithm, to_iso(record.created_at),
             to_iso(record.expires_at), record.status, record.replaces,
             record.signer_id, record.signature),
        )
        self.log(conn, record.key_id, record.owner_id, "create",
                 f"recipient={record.recipient_id} expires={to_iso(record.expires_at)}")

    def get_session_key(self, key_id: str, conn: Optional[sqlite3.Connection] = None) -> SessionKeyRecord:
        sql, params = "SELECT * FROM session_keys WHERE key_id = ?", (key_id,)
        row = conn.execute(sql, params).fetchone() if conn else self.db.query_one(sql, params)
        if row is None:
            raise KeyNotFoundError()
        return _row_to_record(row)

    def list_keys_for_user(self, user_id: str) -> list[SessionKeyRecord]:
        rows = self.db.query_all(
            "SELECT * FROM session_keys WHERE owner_id = ? OR recipient_id = ? ORDER BY created_at DESC",
            (user_id, user_id))
        return [_row_to_record(r) for r in rows]

    def set_status(self, conn: sqlite3.Connection, key_id: str, status: str, *,
                   only_if: Optional[str] = None, replaced_by: Optional[str] = None) -> bool:
        """Change a key's status."""
        if status not in STATUSES:
            raise ValueError(f"Unknown status {status!r}")
        sql = "UPDATE session_keys SET status = ?, replaced_by = COALESCE(?, replaced_by) WHERE key_id = ?"
        params: tuple = (status, replaced_by, key_id)
        if only_if is not None:
            sql += " AND status = ?"
            params += (only_if,)
        return conn.execute(sql, params).rowcount == 1

    def revoke(self, conn: sqlite3.Connection, key_id: str, user_id: str, reason: str,
               at: Optional[datetime] = None) -> bool:
        cur = conn.execute(
            """UPDATE session_keys SET status = 'revoked', revoked_at = ?, revoked_by = ?, revocation_reason = ?
               WHERE key_id = ? AND status != 'revoked'""",
            (to_iso(at or utc_now()), user_id, reason, key_id))
        if cur.rowcount == 1:
            self.log(conn, key_id, user_id, "revoke", f"reason={reason}")
            return True
        return False

    def log(self, conn: Optional[sqlite3.Connection], key_id: Optional[str], user_id: Optional[str],
            action: str, details: str = "") -> None:
        """Append to the audit log."""
        if conn is None:
            with self.db.transaction() as c:
                return self.log(c, key_id, user_id, action, details)
        conn.execute("INSERT INTO key_audit_log (key_id, user_id, action, details, created_at) VALUES (?, ?, ?, ?, ?)",
                     (key_id, user_id, action, details, to_iso(utc_now())))

    def audit_log(self, key_id: Optional[str] = None) -> list[sqlite3.Row]:
        if key_id is None:
            return self.db.query_all("SELECT * FROM key_audit_log ORDER BY id")
        return self.db.query_all("SELECT * FROM key_audit_log WHERE key_id = ? ORDER BY id", (key_id,))
