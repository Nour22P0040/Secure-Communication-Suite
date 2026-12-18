"""Secure Communication Suite server: account directory, key store and message relay."""

from __future__ import annotations

import argparse
import getpass
import logging
import os
import socket
import socketserver
import sqlite3
import sys
import threading
from datetime import timedelta
from pathlib import Path
from typing import Callable, Optional

from Crypto.PublicKey.RSA import RsaKey
from Crypto.Random import get_random_bytes

from crypto_modules import aes_cipher
from crypto_modules import rsa_cipher
from authentication import AuthManager, Session
from authentication import errors as auth_errors
from authentication.password_manager import ProtectedPrivateKey
from database.database import Database, to_iso, utc_now
from key_management import KeyManager
from key_management import errors as kms_errors
from key_management.key_manager import KeyStatus
from networking.secure_channel import ChannelClosed, ChannelError, SecureChannel, server_handshake

__all__ = ["SuiteServer", "MessageStore", "load_or_create_server_key", "ERROR_CODES", "MAX_MESSAGE_SIZE",
           "register_proof", "login_proof"]

log = logging.getLogger("scs.server")

DEFAULT_PORT = 5461
HANDSHAKE_TIMEOUT = 15        # seconds
IDLE_TIMEOUT = 15 * 60        # seconds without a request before the connection is closed
MAX_MESSAGE_SIZE = 11 * 1024 * 1024  # encrypted chat message (file transfer up to ~8 MiB)
MAX_BATCH_BYTES = 8 * 1024 * 1024    # messages per response: must fit in one 16 MiB frame after Base64
HISTORY_PAGE = 50
MAX_FETCH = 100

# Exception class -> error code sent to the client (most specific first).
ERROR_CODES: list[tuple[type, str]] = [
    (auth_errors.AccountLockedError, "locked"),
    (auth_errors.InvalidCredentialsError, "invalid_credentials"),
    (auth_errors.UsernameTakenError, "username_taken"),
    (auth_errors.ValidationError, "validation"),
    (auth_errors.NotAuthenticatedError, "not_authenticated"),
    (auth_errors.UserNotFoundError, "user_not_found"),
    (auth_errors.PrivateKeyDecryptionError, "private_key_error"),
    (kms_errors.KeyNotFoundError, "key_not_found"),
    (kms_errors.KeyAccessDeniedError, "access_denied"),
    (kms_errors.KeyExpiredError, "key_expired"),
    (kms_errors.KeyRotatedError, "key_rotated"),
    (kms_errors.KeyRevokedError, "key_revoked"),
    (kms_errors.UntrustedPublicKeyError, "untrusted_key"),
    (kms_errors.KeySignatureError, "key_signature"),
    (kms_errors.KMSError, "kms_error"),
]


def register_proof(transcript: bytes, user_id: str, username: str) -> bytes:
    """What a registering client signs to prove it holds the private key."""
    return b"SCS-REG-v1|" + transcript + b"|" + user_id.encode() + b"|" + username.encode("utf-8")


def login_proof(transcript: bytes, challenge: bytes, user_id: str) -> bytes:
    """What a logging-in client signs: the server's challenge bound to this channel."""
    return b"SCS-LOGIN-v1|" + transcript + b"|" + challenge + b"|" + user_id.encode()


class BadRequest(ValueError):
    pass


def _field(req: dict, name: str, kind: type = str):
    value = req.get(name)
    if not isinstance(value, kind) or isinstance(value, bool) and kind is not bool:
        raise BadRequest(f"Missing or invalid field '{name}'")
    return value


def _b64(req: dict, name: str) -> bytes:
    try:
        return aes_cipher.b64decode(_field(req, name))
    except ValueError as exc:
        raise BadRequest(f"Field '{name}' is not valid Base64") from exc


def _lifetime(req: dict) -> Optional[timedelta]:
    seconds = req.get("lifetime_seconds")
    if seconds is None:
        return None
    if not isinstance(seconds, int) or isinstance(seconds, bool):
        raise BadRequest("lifetime_seconds must be an integer")
    return timedelta(seconds=seconds)


def delivery_state(row: sqlite3.Row) -> str:
    return "read" if row["read_at"] else "delivered" if row["delivered_at"] else "sent"


class MessageStore:
    """Mailbox of end-to-end encrypted chat messages (the ``messages`` table)."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def add(self, message_id: str, key_id: str, sender_id: str, recipient_id: str, ciphertext: bytes) -> int:
        with self.db.transaction() as conn:
            cur = conn.execute(
                """INSERT INTO messages (message_id, key_id, sender_id, recipient_id, ciphertext, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (message_id, key_id, sender_id, recipient_id, ciphertext, to_iso(utc_now())))
            return cur.lastrowid

    def fetch_undelivered(self, recipient_id: str, limit: int = MAX_FETCH) -> list:
        """Return and mark as delivered the oldest undelivered messages for ``recipient_id``."""
        with self.db.transaction() as conn:
            rows = self._batch(conn, "recipient_id = ? AND delivered_at IS NULL ORDER BY id LIMIT ?",
                               (recipient_id, limit))
            if rows:
                conn.execute(f"UPDATE messages SET delivered_at = ? WHERE id IN ({','.join('?' * len(rows))})",
                             (to_iso(utc_now()), *[r["id"] for r in rows]))
            return rows

    @staticmethod
    def _batch(conn: sqlite3.Connection, where: str, params: tuple) -> list:
        """The first matching messages that fit in one response (always at least one)."""
        ids, total = [], 0
        for row in conn.execute(f"SELECT id, length(ciphertext) AS size FROM messages WHERE {where}", params):
            total += row["size"]
            if ids and total > MAX_BATCH_BYTES:
                break
            ids.append(row["id"])
        return [conn.execute("SELECT * FROM messages WHERE id = ?", (i,)).fetchone() for i in ids]

    def history(self, user_id: str, before_id: Optional[int] = None) -> list:
        """Sent and already delivered messages of ``user_id``, newest first, older than ``before_id``."""
        conn = self.db.connect()
        try:
            return self._batch(
                conn, "(sender_id = ? OR (recipient_id = ? AND delivered_at IS NOT NULL)) AND id < ? "
                      "ORDER BY id DESC LIMIT ?",
                (user_id, user_id, 2**63 - 1 if before_id is None else before_id, HISTORY_PAGE))
        finally:
            conn.close()

    def mark_read(self, recipient_id: str, sender_id: str) -> None:
        with self.db.transaction() as conn:
            conn.execute("""UPDATE messages SET read_at = ? WHERE recipient_id = ? AND sender_id = ?
                            AND delivered_at IS NOT NULL AND read_at IS NULL""",
                         (to_iso(utc_now()), recipient_id, sender_id))

    def receipts(self, sender_id: str, message_ids: list[str]) -> dict[str, str]:
        """Delivery state ("sent", "delivered" or "read") of messages sent by ``sender_id``."""
        rows = self.db.query_all(
            f"SELECT * FROM messages WHERE sender_id = ? AND message_id IN ({','.join('?' * len(message_ids))})",
            (sender_id, *message_ids))
        return {r["message_id"]: delivery_state(r) for r in rows}


class ClientConnection:
    """One client connection: handshake, then a request/response loop."""

    def __init__(self, server: "SuiteServer", sock: socket.socket, address) -> None:
        self.server = server
        self.sock = sock
        self.address = address
        self.channel: Optional[SecureChannel] = None
        self.session: Optional[Session] = None
        self._pending_login = None  # (User, challenge) between "login" and "login_proof"

    @property
    def auth(self) -> AuthManager:
        return self.server.auth

    @property
    def kms(self) -> KeyManager:
        return self.server.kms

    def run(self) -> None:
        try:
            self.sock.settimeout(HANDSHAKE_TIMEOUT)
            self.channel = server_handshake(self.sock, self.server.server_key)
            self.sock.settimeout(self.server.idle_timeout)
            while True:
                request = self.channel.recv()
                response = self.dispatch(request)
                self.channel.send(response)
                if request.get("op") == "bye":
                    break
        except ChannelClosed:
            pass
        except ChannelError as exc:
            log.info("connection %s closed: %s", self.address, exc)
        finally:
            if self.session is not None:
                self.auth.logout_user(self.session)
                self.session = None
            if self.channel is not None:
                self.channel.close()
            else:
                self.sock.close()

    def dispatch(self, request: dict) -> dict:
        op = request.get("op")
        handler: Optional[Callable[[dict], dict]] = getattr(self, f"op_{op}", None) if isinstance(op, str) \
            and op.isidentifier() else None
        if handler is None:
            return {"ok": False, "code": "bad_request", "error": "Unknown operation"}
        try:
            result = handler(request)
            return {"ok": True, **result}
        except BadRequest as exc:
            return {"ok": False, "code": "bad_request", "error": str(exc)}
        except (auth_errors.AuthError, kms_errors.KMSError) as exc:
            code = next(c for cls, c in ERROR_CODES + [(Exception, "error")] if isinstance(exc, cls))
            return {"ok": False, "code": code, "error": str(exc)}
        except (ValueError, rsa_cipher.RSACipherError) as exc:
            return {"ok": False, "code": "bad_request", "error": str(exc)}
        except Exception:  # never leak internals to the client
            log.exception("internal error in %s", op)
            return {"ok": False, "code": "internal", "error": "Internal server error"}

    def _session(self) -> Session:
        return self.auth.require_authenticated(self.session)

    def _user_info(self, user) -> dict:
        return {"user_id": user.user_id, "username": user.username, "public_key": user.public_key,
                "fingerprint": user.public_key_fingerprint}

    def _status(self, status: KeyStatus) -> dict:
        def name(uid: str) -> str:
            try:
                return self.auth.get_user(user_id=uid).username
            except auth_errors.UserNotFoundError:
                return uid[:8]
        return {"key_id": status.key_id, "status": status.status, "algorithm": status.algorithm,
                "owner_id": status.owner_id, "owner": name(status.owner_id),
                "recipient_id": status.recipient_id, "recipient": name(status.recipient_id),
                "created_at": to_iso(status.created_at), "expires_at": to_iso(status.expires_at),
                "revoked_at": to_iso(status.revoked_at), "revocation_reason": status.revocation_reason,
                "replaces": status.replaces, "replaced_by": status.replaced_by}

    def op_server_info(self, req: dict) -> dict:
        return {"version": 1, "kdf_params": self.auth.kdf_params.to_json(), "rsa_bits": self.auth.rsa_bits,
                "max_message_size": MAX_MESSAGE_SIZE}

    def op_register(self, req: dict) -> dict:
        user_id, username = _field(req, "user_id"), _field(req, "username")
        try:
            public_key = rsa_cipher.import_key(_field(req, "public_key"))
        except rsa_cipher.RSACipherError as exc:
            raise auth_errors.ValidationError("Invalid public key") from exc
        if public_key.size_in_bits() < self.auth.rsa_bits:
            raise auth_errors.ValidationError(f"RSA key must have at least {self.auth.rsa_bits} bits")
        if _field(req, "kdf_params") != self.auth.kdf_params.to_json():
            raise auth_errors.ValidationError("Private key must be protected with the server's Argon2id parameters")
        if not rsa_cipher.verify_signature(public_key, register_proof(self.channel.transcript_hash, user_id, username),
                                           _b64(req, "proof")):
            raise auth_errors.ValidationError("Proof of possession of the private key failed")
        protected = ProtectedPrivateKey(_b64(req, "encrypted_private_key"), _b64(req, "private_key_salt"),
                                        _b64(req, "private_key_nonce"), _b64(req, "private_key_tag"))
        user = self.auth.register_user_with_keys(user_id, username, _field(req, "password"), public_key, protected)
        return {"user_id": user.user_id, "fingerprint": user.public_key_fingerprint}

    def op_login(self, req: dict) -> dict:
        self._pending_login = None
        user = self.auth.check_credentials(req.get("username"), req.get("password"))
        challenge = get_random_bytes(32)
        self._pending_login = (user, challenge)
        return {"user_id": user.user_id, "username": user.username, "role": user.role,
                "public_key": user.public_key, "kdf_params": user.kdf_params,
                "encrypted_private_key": aes_cipher.b64encode(user.encrypted_private_key),
                "private_key_salt": aes_cipher.b64encode(user.private_key_salt),
                "private_key_nonce": aes_cipher.b64encode(user.private_key_nonce),
                "private_key_tag": aes_cipher.b64encode(user.private_key_tag),
                "challenge": aes_cipher.b64encode(challenge)}

    def op_login_proof(self, req: dict) -> dict:
        pending, self._pending_login = self._pending_login, None
        if pending is None:
            raise auth_errors.InvalidCredentialsError()
        user, challenge = pending
        public_key = self.auth.get_public_key(user_id=user.user_id)
        if not rsa_cipher.verify_signature(public_key, login_proof(self.channel.transcript_hash, challenge,
                                                                   user.user_id), _b64(req, "signature")):
            raise auth_errors.InvalidCredentialsError()
        if self.session is not None:
            self.auth.logout_user(self.session)
        self.session = self.auth.start_session(user)
        return {"user_id": user.user_id, "username": user.username, "role": user.role,
                "session_expires": to_iso(self.session.expires_at)}

    def op_logout(self, req: dict) -> dict:
        if self.session is not None:
            self.auth.logout_user(self.session)
            self.session = None
        return {}

    def op_bye(self, req: dict) -> dict:
        return {}

    def op_whoami(self, req: dict) -> dict:
        user = self.auth.get_current_user(self.session)
        return {"user_id": user.user_id, "username": user.username, "role": user.role}

    def op_get_user(self, req: dict) -> dict:
        self._session()
        if req.get("user_id") is not None:
            user = self.auth.get_user(user_id=_field(req, "user_id"))
        else:
            user = self.auth.get_user(username=_field(req, "username"))
        return self._user_info(user)

    def op_store_key(self, req: dict) -> dict:
        record = self.kms.store_wrapped_key(self._session(), _field(req, "key_id"), _field(req, "recipient_id"),
                                            _b64(req, "encrypted_key"), _b64(req, "owner_encrypted_key"),
                                            _b64(req, "signature"), _lifetime(req))
        return self._status(self.kms.check_key_status(self.session, record.key_id))

    def op_get_key(self, req: dict) -> dict:
        record, wrapped = self.kms.get_wrapped_key(self._session(), _field(req, "key_id"),
                                                   req.get("purpose", "encrypt"))
        return {**self._status(self.kms.check_key_status(self.session, record.key_id)),
                "wrapped_key": aes_cipher.b64encode(wrapped), "signer_id": record.signer_id,
                "signature": aes_cipher.b64encode(record.signature)}

    def op_key_status(self, req: dict) -> dict:
        return self._status(self.kms.check_key_status(self._session(), _field(req, "key_id")))

    def op_list_keys(self, req: dict) -> dict:
        return {"keys": [self._status(s) for s in self.kms.list_keys(self._session())]}

    def op_rotate_key(self, req: dict) -> dict:
        record = self.kms.rotate_wrapped_key(self._session(), _field(req, "key_id"), _field(req, "new_key_id"),
                                             _b64(req, "encrypted_key"), _b64(req, "owner_encrypted_key"),
                                             _b64(req, "signature"), _lifetime(req))
        return self._status(self.kms.check_key_status(self.session, record.key_id))

    def op_revoke_key(self, req: dict) -> dict:
        return self._status(self.kms.revoke_session_key(self._session(), _field(req, "key_id"),
                                                        _field(req, "reason")))

    def op_send_message(self, req: dict) -> dict:
        live = self._session()
        key_id, message_id = _field(req, "key_id"), _field(req, "message_id")
        if not 16 <= len(message_id) <= 64 or not message_id.isalnum():
            raise BadRequest("Invalid message_id")
        ciphertext = _b64(req, "ciphertext")
        if len(ciphertext) > MAX_MESSAGE_SIZE:
            raise BadRequest("Message too large")
        record = self.kms.authorize_key_use(live, key_id, "encrypt")
        recipient = record.recipient_id if live.user_id == record.owner_id else record.owner_id
        try:
            msg_id = self.server.messages.add(message_id, key_id, live.user_id, recipient, ciphertext)
        except sqlite3.IntegrityError as exc:  # duplicate message_id
            raise BadRequest("Duplicate message_id") from exc
        return {"id": msg_id}

    def op_fetch_messages(self, req: dict) -> dict:
        return self._messages(self.server.messages.fetch_undelivered(self._session().user_id))

    def op_history(self, req: dict) -> dict:
        before = req.get("before_id")
        if before is not None:
            before = _field(req, "before_id", int)
        return self._messages(self.server.messages.history(self._session().user_id, before))

    def op_mark_read(self, req: dict) -> dict:
        self.server.messages.mark_read(self._session().user_id, _field(req, "sender_id"))
        return {}

    def op_receipts(self, req: dict) -> dict:
        live, ids = self._session(), _field(req, "message_ids", list)
        if len(ids) > MAX_FETCH or not all(isinstance(i, str) for i in ids):
            raise BadRequest("Invalid message_ids")
        return {"receipts": self.server.messages.receipts(live.user_id, ids)}

    @staticmethod
    def _messages(rows: list) -> dict:
        return {"messages": [{"id": r["id"], "message_id": r["message_id"], "key_id": r["key_id"],
                              "sender_id": r["sender_id"], "recipient_id": r["recipient_id"],
                              "created_at": r["created_at"], "state": delivery_state(r),
                              "ciphertext": aes_cipher.b64encode(r["ciphertext"])} for r in rows]}


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        ClientConnection(self.server.suite, self.request, self.client_address).run()


class _TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = os.name != "nt"  # on Windows it would let another program take over the port
    daemon_threads = True


class SuiteServer:
    """The server."""

    def __init__(self, server_key: RsaKey, db: Optional[Database] = None, host: str = "127.0.0.1",
                 port: int = DEFAULT_PORT, auth: Optional[AuthManager] = None,
                 idle_timeout: float = IDLE_TIMEOUT) -> None:
        self.server_key = rsa_cipher.validate_key(server_key, require_private=True)
        self.auth = auth or AuthManager(db or Database())
        self.kms = KeyManager(self.auth)
        self.messages = MessageStore(self.auth.db)
        self.idle_timeout = idle_timeout
        self._tcp = _TCPServer((host, port), _Handler)
        self._tcp.suite = self
        self._thread: Optional[threading.Thread] = None

    @property
    def address(self) -> tuple[str, int]:
        return self._tcp.server_address[:2]

    @property
    def fingerprint(self) -> str:
        return rsa_cipher.public_key_fingerprint(self.server_key)

    def start(self) -> "SuiteServer":
        self._thread = threading.Thread(target=self._tcp.serve_forever, name="scs-server", daemon=True)
        self._thread.start()
        return self

    def serve_forever(self) -> None:
        self._tcp.serve_forever()

    def shutdown(self) -> None:
        self._tcp.shutdown()
        self._tcp.server_close()


def load_or_create_server_key(path: Path, passphrase: str, bits: int = rsa_cipher.DEFAULT_KEY_SIZE) -> RsaKey:
    """Load the server's identity key (password-protected PEM) or create it on first start."""
    if path.exists():
        return rsa_cipher.import_key(path.read_bytes(), passphrase)
    private_key, _ = rsa_cipher.generate_key_pair(bits)
    path.write_bytes(rsa_cipher.export_private_key(private_key, passphrase))
    return private_key


def main(argv: Optional[list[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Secure Communication Suite server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--db", default=str(Path(__file__).resolve().parent.parent / "scs_server.db"))
    parser.add_argument("--key", default=str(Path(__file__).resolve().parent.parent / "server_key.pem"))
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    key_path = Path(args.key)
    passphrase = os.environ.get("SCS_SERVER_PASSPHRASE") or getpass.getpass(
        "Server key passphrase" + (": " if key_path.exists() else " (new key, at least 8 characters): "))
    try:
        server_key = load_or_create_server_key(key_path, passphrase)
    except (rsa_cipher.RSACipherError, ValueError) as exc:
        sys.exit(f"Cannot load server key: {exc}")
    server = SuiteServer(server_key, Database(args.db), args.host, args.port)
    host, port = server.address
    print(f"Secure Communication Suite server listening on {host}:{port}", flush=True)
    print(f"Server key fingerprint (give this to clients to pin):\n  {server.fingerprint}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopping.")
        server.shutdown()


if __name__ == "__main__":
    main()
