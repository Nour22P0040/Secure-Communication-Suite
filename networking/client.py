"""Client side of the Secure Communication Suite."""

from __future__ import annotations

import base64
import json
import queue
import secrets
import socket
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF
from Crypto.PublicKey.RSA import RsaKey

from crypto_modules import aes_cipher
from crypto_modules import rsa_cipher
from authentication import errors as auth_errors
from authentication import password_manager as pm
from database.database import from_iso, utc_now
from crypto_modules.encryption_worker import STOP, DecryptionWorker, EncryptionWorker
from crypto_modules.file_encryption import decrypt_file, encrypt_data
from crypto_modules.hashing import hash_message, verify_hash
from key_management import errors as kms_errors
from key_management import key_distribution as kd
from key_management.key_generator import ALGORITHM, generate_key_id, generate_session_key
from networking.secure_channel import ChannelError, SecureChannel, client_handshake, normalise_fingerprint
from networking.server import ERROR_CODES, login_proof, register_proof

__all__ = ["SecureClient", "SuiteClient", "ChatMessage", "RemoteError", "KnownServers", "KnownContacts",
           "MAX_FILE_SIZE", "DEFAULT_PORT"]

DEFAULT_PORT = 5461
MAX_FILE_SIZE = 8 * 1024 * 1024
HISTORY_LIMIT = 200
CHAT_KEY_LIFETIME = timedelta(hours=24)
_CHAT_AAD = "SCS-CHAT-v1"
_MESSAGE_SIGNATURE = "SCS-MSGSIG-v1"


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
    message_id: str = ""
    peer_id: str = ""               # the other person in the conversation
    peer: str = ""
    sha256: str = ""                # verified hash of the text or file
    state: str = "sent"             # "sent", "delivered" or "read"


def chat_aad(key_id: str, sender_id: str, recipient_id: str, message_id: str) -> str:
    return "|".join((_CHAT_AAD, key_id, sender_id, recipient_id, message_id))


def _signed_message(aad: str, kind: str, name: str, digest: str) -> bytes:
    """What the sender signs: the message's identity (AAD), type, file name and SHA-256 hash."""
    return json.dumps([_MESSAGE_SIGNATURE, aad, kind, name, digest]).encode("utf-8")


def _run_worker(worker, item):
    """Pass one item through a queue-based crypto worker and return its result."""
    worker.input_queue.put(item)
    result = worker.output_queue.get()
    if not result.ok:
        raise aes_cipher.DecryptionError(result.error)
    return result.value


class SuiteClient:
    """A logged-in (or not yet logged-in) user of a server."""

    def __init__(self, connection: SecureClient, contacts: Optional["KnownContacts"] = None) -> None:
        self.conn = connection
        self.contacts = contacts or KnownContacts()
        self._public_keys: dict[str, RsaKey] = {}
        self._encryptors: dict[str, tuple[dict, EncryptionWorker]] = {}  # key ID -> (key info, worker)
        self._active_keys: dict[str, str] = {}                           # user ID -> key ID used for sending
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
        self._forget()
        self.user_id, self.username, self.role = done["user_id"], done["username"], done["role"]
        self.private_key = private_key

    def logout(self) -> None:
        try:
            self.conn.request("logout")
        finally:
            self.user_id = self.username = self.role = None
            self._forget()

    def _forget(self) -> None:
        """Drop the private key, the session keys and everything else tied to the login."""
        self.private_key = None
        for _info, worker in self._encryptors.values():
            worker.input_queue.put(STOP)
        for cache in (self._encryptors, self._active_keys, self._users, self._public_keys, self._seen_messages):
            cache.clear()

    def close(self) -> None:
        self._forget()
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
        if user_id is not None and info["user_id"] != user_id:
            raise kms_errors.UntrustedPublicKeyError("Directory returned a different user")
        self.contacts.check(self.user_id, info["user_id"], info["username"], rsa_cipher.public_key_fingerprint(key))
        self._users[info["user_id"]] = info
        self._public_keys[info["user_id"]] = key
        return info, key

    def _public_key_of(self, user_id: str) -> RsaKey:
        if user_id == self.user_id:
            return self._require_login().publickey()
        return self._public_keys.get(user_id) or self.lookup_user(user_id=user_id)[1]

    def username_of(self, user_id: str) -> str:
        if user_id == self.user_id:
            return self.username
        if user_id not in self._users:
            self.lookup_user(user_id=user_id)
        return self._users[user_id]["username"]

    @property
    def fingerprint(self) -> str:
        """This user's own public-key fingerprint."""
        return rsa_cipher.public_key_fingerprint(self._require_login())

    def fingerprint_of(self, user_id: str) -> str:
        return rsa_cipher.public_key_fingerprint(self._public_key_of(user_id))

    def _sign_key(self, key: bytes, key_id: str, owner_id: str, recipient_id: str) -> str:
        context = kd.build_context(key_id, owner_id, recipient_id, ALGORITHM)
        return aes_cipher.b64encode(kd.sign_session_key(key, context, self.user_id, self.private_key))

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
                                 signature=self._sign_key(key, key_id, self.user_id, peer["user_id"]),
                                 lifetime_seconds=int(lifetime.total_seconds()))

    def get_session_key(self, key_id: str, purpose: str = "encrypt") -> tuple[dict, bytes]:
        """Fetch the copy wrapped for this user (server checks access and status), unwrap it here and check
        that one of the two participants signed it."""
        private_key = self._require_login()
        r = self.conn.request("get_key", key_id=key_id, purpose=purpose)
        if r["key_id"] != key_id or r["algorithm"] != ALGORITHM or self.user_id not in (r["owner_id"],
                                                                                         r["recipient_id"]):
            raise kms_errors.KeyUnwrapError("Server returned a key for a different session")
        context = kd.build_context(r["key_id"], r["owner_id"], r["recipient_id"], r["algorithm"])
        key = kd.receive_session_key(aes_cipher.b64decode(r["wrapped_key"]), private_key, context)
        signer = r.get("signer_id")
        if signer not in (r["owner_id"], r["recipient_id"]):
            raise kms_errors.KeySignatureError()
        kd.verify_session_key(key, context, signer, self._public_key_of(signer), aes_cipher.b64decode(r["signature"]))
        return r, key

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
                                 signature=self._sign_key(key, new_id, old["owner_id"], old["recipient_id"]),
                                 lifetime_seconds=int(lifetime.total_seconds()))

    def revoke_key(self, key_id: str, reason: str) -> dict:
        self._require_login()
        return self.conn.request("revoke_key", key_id=key_id, reason=reason)

    def _encryptor(self, key_id: str) -> tuple[dict, EncryptionWorker]:
        """The encryption worker that holds this session key (started on first use)."""
        if key_id not in self._encryptors:
            info, key = self.get_session_key(key_id, "encrypt")
            worker = EncryptionWorker(queue.Queue(), queue.Queue(), key, name=f"encrypt-{key_id[:8]}")
            worker.start()
            self._encryptors[key_id] = (info, worker)
        return self._encryptors[key_id]

    def _drop_encryptor(self, key_id: str) -> None:
        entry = self._encryptors.pop(key_id, None)
        if entry is not None:
            entry[1].input_queue.put(STOP)

    def _send(self, key_id: str, kind: str, content: bytes, body: str, name: str = "") -> ChatMessage:
        """Hash, sign, encrypt, send."""
        private_key = self._require_login()
        info, worker = self._encryptor(key_id)
        peer = info["recipient_id"] if info["owner_id"] == self.user_id else info["owner_id"]
        message_id = secrets.token_hex(16)
        aad = chat_aad(key_id, self.user_id, peer, message_id)
        digest = hash_message(content)
        signature = rsa_cipher.sign_message(private_key, _signed_message(aad, kind, name, digest))
        payload = {"kind": kind, "name": name, "body": body, "sha256": digest,
                   "signature": aes_cipher.b64encode(signature)}
        enc = _run_worker(worker, (json.dumps(payload, separators=(",", ":")), aad))
        try:
            self.conn.request("send_message", key_id=key_id, message_id=message_id,
                              ciphertext=aes_cipher.b64encode(enc.to_bytes()))
        except kms_errors.KMSError:  # expired, rotated or revoked since the worker was started
            self._drop_encryptor(key_id)
            raise
        self._seen_messages.add(message_id)
        return ChatMessage(key_id, self.username, utc_now(), kind, text=body if kind == "text" else "",
                           file_name=name, file_data=content if kind == "file" else b"", outgoing=True,
                           message_id=message_id, peer_id=peer, peer=self.username_of(peer), sha256=digest)

    def send_text(self, key_id: str, text: str) -> ChatMessage:
        if not isinstance(text, str) or not text:
            raise ValueError("Message is empty")
        return self._send(key_id, "text", text.encode("utf-8"), text)

    def send_file(self, key_id: str, path) -> ChatMessage:
        path = Path(path)
        if path.stat().st_size > MAX_FILE_SIZE:
            raise ValueError(f"File too large (max {MAX_FILE_SIZE // (1024 * 1024)} MiB)")
        data = path.read_bytes()
        return self._send(key_id, "file", data, base64.b64encode(data).decode("ascii"), path.name)

    def current_key(self, peer_id: str) -> Optional[str]:
        """ID of the newest active, correctly signed session key shared with ``peer_id``."""
        for k in self.list_keys():
            if k["status"] == "active" and {k["owner_id"], k["recipient_id"]} == {self.user_id, peer_id}:
                try:
                    self._encryptor(k["key_id"])
                except kms_errors.KMSError:
                    continue
                self._active_keys[peer_id] = k["key_id"]
                return k["key_id"]
        return None

    def ensure_key(self, peer_id: str) -> str:
        """A usable session key with ``peer_id``, created if there is none."""
        key_id = self._active_keys.get(peer_id) or self.current_key(peer_id)
        if key_id is None:
            key_id = self.create_session(self.username_of(peer_id), CHAT_KEY_LIFETIME)["key_id"]
            self._active_keys[peer_id] = key_id
        return key_id

    def forget_active_key(self, peer_id: str) -> None:
        """Choose the sending key again for the next message (after a rotation or revocation)."""
        self._active_keys.pop(peer_id, None)

    def _send_to(self, peer_id: str, send) -> ChatMessage:
        try:
            return send(self.ensure_key(peer_id))
        except kms_errors.KeyInactiveError:  # expired, rotated or revoked: pick or create another key
            self.forget_active_key(peer_id)
            return send(self.ensure_key(peer_id))

    def send_text_to(self, peer_id: str, text: str) -> ChatMessage:
        return self._send_to(peer_id, lambda key_id: self.send_text(key_id, text))

    def send_file_to(self, peer_id: str, path) -> ChatMessage:
        return self._send_to(peer_id, lambda key_id: self.send_file(key_id, path))

    def _file_key(self) -> bytes:
        """AES-256 key for files kept on this user's computer, derived from the private key (never stored)."""
        key = self._require_login()
        return HKDF(key.d.to_bytes(key.size_in_bytes(), "big"), aes_cipher.KEY_SIZE, salt=self.user_id.encode(),
                    hashmod=SHA256, context=b"SCS-FILES-v1")

    def save_encrypted(self, data: bytes, path) -> None:
        """Save a received file so that only this user can open it, after logging in."""
        encrypt_data(self._file_key(), data, path)

    def open_encrypted(self, path, output_path) -> None:
        """Decrypt a file written by :meth:`save_encrypted`."""
        decrypt_file(self._file_key(), path, output_path)

    def mark_read(self, peer_id: str) -> None:
        self.conn.request("mark_read", sender_id=peer_id)

    def receipts(self, message_ids: list[str]) -> dict[str, str]:
        return self.conn.request("receipts", message_ids=message_ids)["receipts"]

    def fetch_messages(self) -> list[ChatMessage]:
        """Download and decrypt new messages."""
        self._require_login()
        return self._open_all(self.conn.request("fetch_messages")["messages"])

    def load_history(self) -> list[ChatMessage]:
        """Earlier messages, sent and received, oldest first."""
        self._require_login()
        rows: list[dict] = []
        while len(rows) < HISTORY_LIMIT:
            page = self.conn.request("history", before_id=rows[-1]["id"] if rows else None)["messages"]
            if not page:
                break
            rows += page
        return self._open_all(rows[HISTORY_LIMIT - 1::-1])

    def _open_all(self, rows: list[dict]) -> list[ChatMessage]:
        workers: dict[str, tuple[dict, DecryptionWorker]] = {}
        try:
            return [self._open(m, workers) for m in rows]
        finally:
            for _info, worker in workers.values():
                worker.input_queue.put(STOP)

    def _open(self, m: dict, workers: dict) -> ChatMessage:
        """Decrypt one message, then verify its SHA-256 hash and the sender's signature."""
        key_id, sender_id, message_id = str(m.get("key_id")), str(m.get("sender_id")), str(m.get("message_id"))
        outgoing = sender_id == self.user_id
        peer_id = str(m.get("recipient_id")) if outgoing else sender_id
        out = ChatMessage(key_id, "?", None, "error", outgoing=outgoing, message_id=message_id, peer_id=peer_id,
                          peer=peer_id[:8], state=str(m.get("state", "sent")))
        try:
            out.created_at = from_iso(m.get("created_at"))
            out.peer = self.username_of(peer_id)
            out.sender = self.username if outgoing else out.peer
            if self.user_id not in (sender_id, m["recipient_id"]) or message_id in self._seen_messages:
                raise aes_cipher.DecryptionError("Unexpected or replayed message")
            if key_id not in workers:
                info, key = self.get_session_key(key_id, "decrypt")
                worker = DecryptionWorker(queue.Queue(), queue.Queue(), key, name=f"decrypt-{key_id[:8]}")
                worker.start()
                workers[key_id] = (info, worker)
            info, worker = workers[key_id]
            if {sender_id, m["recipient_id"]} != {info["owner_id"], info["recipient_id"]}:
                raise aes_cipher.DecryptionError("Message does not belong to this session key")
            aad = chat_aad(key_id, sender_id, m["recipient_id"], message_id)
            enc = aes_cipher.EncryptedMessage.from_bytes(aes_cipher.b64decode(m["ciphertext"]))
            payload = json.loads(_run_worker(worker, (enc, aad)).decode("utf-8"))
            kind, name, body, digest = (str(payload[k]) for k in ("kind", "name", "body", "sha256"))
            if kind not in ("text", "file"):
                raise ValueError("Unknown message type")
            content = body.encode("utf-8") if kind == "text" else base64.b64decode(body, validate=True)
            if not verify_hash(content, digest):
                raise aes_cipher.DecryptionError("SHA-256 hash does not match: content was changed")
            if not rsa_cipher.verify_signature(self._public_key_of(sender_id), _signed_message(aad, kind, name, digest),
                                               aes_cipher.b64decode(payload["signature"])):
                raise aes_cipher.DecryptionError("Sender's signature is invalid")
            self._seen_messages.add(message_id)
            out.kind, out.sha256 = kind, digest
            if kind == "text":
                out.text = body
            else:
                out.file_name, out.file_data = Path(name).name or "file", content
        except (aes_cipher.AESCipherError, auth_errors.UserNotFoundError, kms_errors.KMSError, KeyError,
                ValueError, TypeError) as exc:
            out.text = f"Message could not be opened: {exc}"
        return out


class KnownContacts:
    """Pinned public-key fingerprints of other users (trust on first use).

    After the first contact, a server that presents another key for the same person is detected.
    Without ``path`` the pins are kept in memory only.
    """

    DEFAULT_PATH = Path.home() / ".scs" / "known_contacts.json"

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = path
        self._data: dict[str, dict[str, dict]] = {}
        if path is not None and path.exists():
            self._data = json.loads(path.read_text(encoding="utf-8"))

    def check(self, my_id: str, user_id: str, username: str, fingerprint: str) -> None:
        mine = self._data.setdefault(my_id, {})
        for known_id, known in mine.items():
            same_person = known_id == user_id or known["username"].lower() == username.lower()
            if same_person and (known_id, known["username"], known["fingerprint"]) != (user_id, username, fingerprint):
                raise kms_errors.UntrustedPublicKeyError(
                    f"The key of '{known['username']}' changed since you first talked: possible attack")
        if user_id not in mine:
            mine[user_id] = {"username": username, "fingerprint": fingerprint}
            if self.path is not None:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self.path.write_text(json.dumps(self._data, indent=2), encoding="utf-8")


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
