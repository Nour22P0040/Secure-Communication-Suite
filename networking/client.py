"""Client side of the Secure Communication Suite."""

from __future__ import annotations

import base64
import json
import secrets
import socket
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

from Crypto.PublicKey.RSA import RsaKey

import aes_cipher
import rsa_cipher
from authentication import errors as auth_errors
from authentication import password_manager as pm
from database.database import from_iso
from key_management import errors as kms_errors
from key_management import key_distribution as kd
from key_management.key_generator import ALGORITHM, generate_key_id, generate_session_key
from networking.secure_channel import ChannelError, SecureChannel, client_handshake, normalise_fingerprint
from networking.server import ERROR_CODES, login_proof, register_proof

__all__ = ["SecureClient", "SuiteClient", "ChatMessage", "RemoteError", "KnownServers",
           "MAX_FILE_SIZE", "DEFAULT_PORT"]

DEFAULT_PORT = 5461
MAX_FILE_SIZE = 8 * 1024 * 1024
_CHAT_AAD = "SCS-CHAT-v1"


class RemoteError(Exception):
    """A server error with no more specific local exception class."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


_CODE_TO_CLASS = {code: cls for cls, code in ERROR_CODES}


def _raise_remote(response: dict) -> None:
    code, message = str(response.get("code", "error")), str(response.get("error", "Request failed"))
    cls = _CODE_TO_CLASS.get(code)
    if cls is None:
        raise RemoteError(code, message)
    raise cls(message)


class SecureClient:
    """An encrypted connection to the server."""

    def __init__(self, host: str, port: int = DEFAULT_PORT, expected_fingerprint: Optional[str] = None,
                 allow_unpinned: bool = False, timeout: float = 60) -> None:
        sock = socket.create_connection((host, port), timeout=timeout)
        try:
            self.channel: SecureChannel = client_handshake(sock, expected_fingerprint, allow_unpinned)
        except BaseException:
            sock.close()
            raise
        self._lock = threading.Lock()

    @property
    def server_fingerprint(self) -> str:
        return self.channel.peer_fingerprint

    @property
    def transcript_hash(self) -> bytes:
        return self.channel.transcript_hash

    def request(self, op: str, **fields) -> dict:
        with self._lock:
            self.channel.send({"op": op, **fields})
            response = self.channel.recv()
        if not response.get("ok"):
            _raise_remote(response)
        return response

    def close(self) -> None:
        if not self.channel.closed:
            try:
                self.request("bye")
            except (ChannelError, RemoteError, OSError):
                pass
            self.channel.close()


@dataclass
class ChatMessage:
    """A received (or sent) chat item after decryption."""

    key_id: str
    sender: str
    created_at: Optional[datetime]
    kind: str                       # "text", "file" or "error"
    text: str = ""
    file_name: str = ""
    file_data: bytes = b""
    outgoing: bool = False


def chat_aad(key_id: str, sender_id: str, recipient_id: str, message_id: str) -> str:
    return "|".join((_CHAT_AAD, key_id, sender_id, recipient_id, message_id))


class SuiteClient:
    """A logged-in (or not yet logged-in) user of a server."""

    def __init__(self, connection: SecureClient) -> None:
        self.conn = connection
        self.user_id: Optional[str] = None
        self.username: Optional[str] = None
        self.role: Optional[str] = None
        self.private_key: Optional[RsaKey] = None
        self._seen_messages: set[str] = set()
        self._users: dict[str, dict] = {}

    @property
    def logged_in(self) -> bool:
        return self.private_key is not None

    def register(self, username: str, password: str) -> str:
        """Create an account."""
        pm.validate_username(username)
        pm.validate_password(password, username)
        info = self.conn.request("server_info")
        params = pm.Argon2Params.from_json(info["kdf_params"])
        user_id = generate_key_id()  # random 128-bit hex ID, bound into the encrypted private key
        private_key, public_key = rsa_cipher.generate_key_pair(int(info["rsa_bits"]))
        protected = pm.encrypt_private_key(private_key, password, user_id, params)
        proof = rsa_cipher.sign_message(private_key, register_proof(self.conn.transcript_hash, user_id, username))
        b64 = aes_cipher.b64encode
        result = self.conn.request(
            "register", user_id=user_id, username=username, password=password,
            public_key=rsa_cipher.export_public_key(public_key).decode("ascii"), kdf_params=params.to_json(),
            encrypted_private_key=b64(protected.ciphertext), private_key_salt=b64(protected.salt),
            private_key_nonce=b64(protected.nonce), private_key_tag=b64(protected.tag), proof=b64(proof))
        return result["fingerprint"]

    def login(self, username: str, password: str) -> None:
        """Password check on the server, private key unlocked here, then a signed challenge."""
        r = self.conn.request("login", username=username, password=password)
        protected = pm.ProtectedPrivateKey(aes_cipher.b64decode(r["encrypted_private_key"]),
                                           aes_cipher.b64decode(r["private_key_salt"]),
                                           aes_cipher.b64decode(r["private_key_nonce"]),
                                           aes_cipher.b64decode(r["private_key_tag"]))
        private_key = pm.decrypt_private_key(protected, password, r["user_id"],
                                             pm.Argon2Params.from_json(r["kdf_params"]))
        public_key = rsa_cipher.import_key(r["public_key"])
        if public_key.n != private_key.n or public_key.e != private_key.e:
            raise auth_errors.PrivateKeyDecryptionError("The private key does not match the registered public key")
        challenge = aes_cipher.b64decode(r["challenge"])
        signature = rsa_cipher.sign_message(private_key, login_proof(self.conn.transcript_hash, challenge,
                                                                     r["user_id"]))
        done = self.conn.request("login_proof", signature=aes_cipher.b64encode(signature))
        self.user_id, self.username, self.role = done["user_id"], done["username"], done["role"]
        self.private_key = private_key

    def logout(self) -> None:
        try:
            self.conn.request("logout")
        finally:
            self.user_id = self.username = self.role = None
            self.private_key = None
            self._users.clear()

    def close(self) -> None:
        self.private_key = None
        self.conn.close()

    def _require_login(self) -> RsaKey:
        if self.private_key is None:
            raise auth_errors.NotAuthenticatedError()
        return self.private_key

    def lookup_user(self, *, username: Optional[str] = None, user_id: Optional[str] = None,
                    expected_fingerprint: Optional[str] = None) -> tuple[dict, RsaKey]:
        """A user's directory entry and public key, verified against the registered fingerprint."""
        self._require_login()
        info = self.conn.request("get_user", username=username) if user_id is None \
            else self.conn.request("get_user", user_id=user_id)
        try:
            key = rsa_cipher.import_key(info["public_key"])
        except rsa_cipher.RSACipherError as exc:
            raise kms_errors.UntrustedPublicKeyError("Directory returned an invalid public key") from exc
        kd.verify_public_key(key, info["fingerprint"])
        if expected_fingerprint:
            kd.verify_public_key(key, expected_fingerprint)
        self._users[info["user_id"]] = info
        return info, key

    def _public_key_of(self, user_id: str) -> RsaKey:
        if user_id == self.user_id:
            return self._require_login().publickey()
        return self.lookup_user(user_id=user_id)[1]

    def create_session(self, recipient: str, lifetime: timedelta = timedelta(hours=1),
                       recipient_fingerprint: Optional[str] = None) -> dict:
        """New AES-256 session key with ``recipient``, generated and wrapped on this machine."""
        self._require_login()
        peer, peer_key = self.lookup_user(username=recipient, expected_fingerprint=recipient_fingerprint)
        key_id, key = generate_key_id(), generate_session_key()
        enc_r, enc_o = kd.wrap_for_participants(key, key_id, self.user_id, self.private_key.publickey(),
                                                peer["user_id"], peer_key)
        return self.conn.request("store_key", key_id=key_id, recipient_id=peer["user_id"],
                                 encrypted_key=aes_cipher.b64encode(enc_r),
                                 owner_encrypted_key=aes_cipher.b64encode(enc_o),
                                 lifetime_seconds=int(lifetime.total_seconds()))

    def get_session_key(self, key_id: str, purpose: str = "encrypt") -> tuple[dict, bytes]:
        """Fetch the copy wrapped for this user (server checks access and status) and unwrap it here."""
        private_key = self._require_login()
        r = self.conn.request("get_key", key_id=key_id, purpose=purpose)
        if r["key_id"] != key_id or r["algorithm"] != ALGORITHM or self.user_id not in (r["owner_id"],
                                                                                         r["recipient_id"]):
            raise kms_errors.KeyUnwrapError("Server returned a key for a different session")
        context = kd.build_context(r["key_id"], r["owner_id"], r["recipient_id"], r["algorithm"])
        return r, kd.receive_session_key(aes_cipher.b64decode(r["wrapped_key"]), private_key, context)

    def list_keys(self) -> list[dict]:
        self._require_login()
        return self.conn.request("list_keys")["keys"]

    def key_status(self, key_id: str) -> dict:
        self._require_login()
        return self.conn.request("key_status", key_id=key_id)

    def rotate_key(self, key_id: str, lifetime: timedelta = timedelta(hours=1)) -> dict:
        """Replace a session key: new key generated and wrapped here; the server retires the old one atomically."""
        self._require_login()
        old = self.key_status(key_id)
        new_id, key = generate_key_id(), generate_session_key()
        enc_r, enc_o = kd.wrap_for_participants(key, new_id, old["owner_id"], self._public_key_of(old["owner_id"]),
                                                old["recipient_id"], self._public_key_of(old["recipient_id"]))
        return self.conn.request("rotate_key", key_id=key_id, new_key_id=new_id,
                                 encrypted_key=aes_cipher.b64encode(enc_r),
                                 owner_encrypted_key=aes_cipher.b64encode(enc_o),
                                 lifetime_seconds=int(lifetime.total_seconds()))

    def revoke_key(self, key_id: str, reason: str) -> dict:
        self._require_login()
        return self.conn.request("revoke_key", key_id=key_id, reason=reason)

    def _send(self, key_id: str, payload: dict) -> None:
        info, key = self.get_session_key(key_id, "encrypt")
        peer = info["recipient_id"] if info["owner_id"] == self.user_id else info["owner_id"]
        message_id = secrets.token_hex(16)
        enc = aes_cipher.encrypt_message(key, json.dumps(payload, separators=(",", ":")),
                                         aad=chat_aad(key_id, self.user_id, peer, message_id))
        self.conn.request("send_message", key_id=key_id, message_id=message_id,
                          ciphertext=aes_cipher.b64encode(enc.to_bytes()))

    def send_text(self, key_id: str, text: str) -> None:
        if not isinstance(text, str) or not text:
            raise ValueError("Message is empty")
        self._send(key_id, {"kind": "text", "body": text})

    def send_file(self, key_id: str, path) -> None:
        path = Path(path)
        data = path.read_bytes()
        if len(data) > MAX_FILE_SIZE:
            raise ValueError(f"File too large (max {MAX_FILE_SIZE // (1024 * 1024)} MiB)")
        self._send(key_id, {"kind": "file", "name": path.name, "data": base64.b64encode(data).decode("ascii")})

    def fetch_messages(self) -> list[ChatMessage]:
        """Download and decrypt new messages."""
        self._require_login()
        out: list[ChatMessage] = []
        keys: dict[str, bytes] = {}
        for m in self.conn.request("fetch_messages")["messages"]:
            created = from_iso(m.get("created_at"))
            sender = str(m.get("sender", "?"))
            try:
                if m["recipient_id"] != self.user_id or m["message_id"] in self._seen_messages:
                    raise aes_cipher.DecryptionError("Unexpected or replayed message")
                if m["key_id"] not in keys:
                    keys[m["key_id"]] = self.get_session_key(m["key_id"], "decrypt")[1]
                enc = aes_cipher.EncryptedMessage.from_bytes(aes_cipher.b64decode(m["ciphertext"]))
                plain = aes_cipher.decrypt_message(keys[m["key_id"]], enc.ciphertext, enc.nonce, enc.tag,
                                                   aad=chat_aad(m["key_id"], m["sender_id"], self.user_id,
                                                                m["message_id"]))
                payload = json.loads(plain.decode("utf-8"))
                self._seen_messages.add(m["message_id"])
                if payload.get("kind") == "file":
                    out.append(ChatMessage(m["key_id"], sender, created, "file",
                                           file_name=Path(str(payload["name"])).name or "file",
                                           file_data=base64.b64decode(payload["data"], validate=True)))
                else:
                    out.append(ChatMessage(m["key_id"], sender, created, "text", text=str(payload["body"])))
            except (aes_cipher.DecryptionError, kms_errors.KMSError, KeyError, ValueError, TypeError) as exc:
                out.append(ChatMessage(str(m.get("key_id", "")), sender, created, "error",
                                       text=f"Message could not be decrypted: {exc}"))
        return out


class KnownServers:
    """Pinned server fingerprints (trust on first use), stored in ``~/.scs/known_servers.json``."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = path or Path.home() / ".scs" / "known_servers.json"

    def _load(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def get(self, host: str, port: int) -> Optional[str]:
        return self._load().get(f"{host}:{port}")

    def pin(self, host: str, port: int, fingerprint: str) -> None:
        data = self._load()
        data[f"{host}:{port}"] = fingerprint
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    @staticmethod
    def matches(a: str, b: str) -> bool:
        return normalise_fingerprint(a) == normalise_fingerprint(b)
