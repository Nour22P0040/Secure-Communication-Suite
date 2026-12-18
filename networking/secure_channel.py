"""Secure channel over TCP: handshake and record layer (Internet Services Security module)."""

from __future__ import annotations

import hmac
import json
import socket
import struct
import threading
from typing import Optional

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF
from Crypto.PublicKey.RSA import RsaKey
from Crypto.Random import get_random_bytes

from crypto_modules import aes_cipher
from crypto_modules import rsa_cipher

__all__ = [
    "PROTOCOL_VERSION",
    "MAX_FRAME_SIZE",
    "ChannelError",
    "ChannelClosed",
    "HandshakeError",
    "UntrustedServerError",
    "SecureChannel",
    "send_frame",
    "recv_frame",
    "client_handshake",
    "server_handshake",
    "normalise_fingerprint",
]

PROTOCOL_VERSION = 1
MAX_FRAME_SIZE = 16 * 1024 * 1024
NONCE_SIZE = 32
PRE_MASTER_SIZE = 32
_HS = b"SCS-HS-v1|"
_REC = b"SCS-REC-v1|"
_LEN = struct.Struct(">I")
_SEQ = struct.Struct(">Q")


class ChannelError(Exception):
    """The channel failed (bad record, wrong sequence, protocol error)."""


class ChannelClosed(ChannelError):
    """The peer closed the connection."""


class HandshakeError(ChannelError):
    """The handshake failed: the peer could not be authenticated or the messages were invalid."""


class UntrustedServerError(HandshakeError):
    """The server's public key does not match the pinned fingerprint."""


def normalise_fingerprint(fp: str) -> str:
    return "".join(ch for ch in str(fp).lower() if ch in "0123456789abcdef")


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = sock.recv(min(n - len(buf), 1 << 20))
        except socket.timeout as exc:
            raise ChannelError("Connection timed out") from exc
        except OSError as exc:
            raise ChannelClosed("Connection lost") from exc
        if not chunk:
            raise ChannelClosed("Connection closed by peer")
        buf += chunk
    return bytes(buf)


def send_frame(sock: socket.socket, payload: bytes) -> None:
    if len(payload) > MAX_FRAME_SIZE:
        raise ChannelError("Frame too large")
    try:
        sock.sendall(_LEN.pack(len(payload)) + payload)
    except OSError as exc:
        raise ChannelClosed("Connection lost") from exc


def recv_frame(sock: socket.socket) -> bytes:
    (length,) = _LEN.unpack(_recv_exact(sock, _LEN.size))
    if length > MAX_FRAME_SIZE:
        raise ChannelError("Frame too large")
    return _recv_exact(sock, length)


class SecureChannel:
    """An established channel."""

    def __init__(self, sock: socket.socket, send_key: bytes, recv_key: bytes, send_label: bytes,
                 recv_label: bytes, transcript_hash: bytes, peer_fingerprint: str = "") -> None:
        self.sock = sock
        self._send_key, self._recv_key = send_key, recv_key
        self._send_label, self._recv_label = send_label, recv_label
        self._send_seq = 0
        self._recv_seq = 0
        self._send_lock = threading.Lock()
        self.transcript_hash = transcript_hash
        self.peer_fingerprint = peer_fingerprint
        self.closed = False

    @staticmethod
    def _aad(label: bytes, seq: int, length: int) -> bytes:
        return _REC + label + b"|" + _SEQ.pack(seq) + _LEN.pack(length)

    def send_bytes(self, data: bytes) -> None:
        with self._send_lock:
            if self.closed:
                raise ChannelClosed("Channel is closed")
            seq = self._send_seq
            length = _SEQ.size + aes_cipher.NONCE_SIZE + len(data) + aes_cipher.TAG_SIZE
            enc = aes_cipher.encrypt_message(self._send_key, data, aad=self._aad(self._send_label, seq, length))
            send_frame(self.sock, _SEQ.pack(seq) + enc.to_bytes())
            self._send_seq += 1

    def recv_bytes(self) -> bytes:
        frame = recv_frame(self.sock)
        try:
            if len(frame) < _SEQ.size + aes_cipher.NONCE_SIZE + aes_cipher.TAG_SIZE:
                raise ChannelError("Malformed record")
            (seq,) = _SEQ.unpack(frame[:_SEQ.size])
            if seq != self._recv_seq:
                raise ChannelError("Record out of sequence (replayed, dropped or reordered)")
            enc = aes_cipher.EncryptedMessage.from_bytes(frame[_SEQ.size:])
            data = aes_cipher.decrypt_message(self._recv_key, enc.ciphertext, enc.nonce, enc.tag,
                                              aad=self._aad(self._recv_label, seq, len(frame)))
        except aes_cipher.DecryptionError as exc:
            self.close()
            raise ChannelError("Record failed authentication") from exc
        except ChannelError:
            self.close()
            raise
        self._recv_seq += 1
        return data

    def send(self, obj: dict) -> None:
        self.send_bytes(json.dumps(obj, separators=(",", ":")).encode("utf-8"))

    def recv(self) -> dict:
        data = self.recv_bytes()
        try:
            obj = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self.close()
            raise ChannelError("Malformed message") from exc
        if not isinstance(obj, dict):
            self.close()
            raise ChannelError("Malformed message")
        return obj

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.sock.close()


def _encode(obj: dict) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _decode(frame: bytes, expected_type: str) -> dict:
    try:
        obj = json.loads(frame.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HandshakeError("Malformed handshake message") from exc
    if not isinstance(obj, dict) or obj.get("type") != expected_type:
        raise HandshakeError(f"Expected {expected_type}")
    return obj


def _b64field(obj: dict, name: str, size: Optional[int] = None) -> bytes:
    try:
        value = aes_cipher.b64decode(obj[name])
    except (KeyError, TypeError, ValueError) as exc:
        raise HandshakeError(f"Malformed field {name}") from exc
    if size is not None and len(value) != size:
        raise HandshakeError(f"Field {name} has the wrong size")
    return value


def _h(*parts: bytes) -> bytes:
    h = SHA256.new()
    for part in parts:
        h.update(_LEN.pack(len(part)) + part)  # length-prefixed: unambiguous
    return h.digest()


def _derive_keys(pre_master: bytes, n_c: bytes, n_s: bytes, transcript: bytes) -> tuple[bytes, bytes]:
    k_c2s, k_s2c = HKDF(pre_master, aes_cipher.KEY_SIZE, salt=n_c + n_s, hashmod=SHA256, num_keys=2,
                        context=b"SCS-channel-v1|" + transcript)
    return k_c2s, k_s2c


def _check_finished(channel: SecureChannel, transcript: bytes) -> None:
    try:
        msg = channel.recv()
    except ChannelError as exc:
        raise HandshakeError("Handshake verification failed") from exc
    if msg.get("type") != "finished" or not hmac.compare_digest(str(msg.get("transcript", "")), transcript.hex()):
        channel.close()
        raise HandshakeError("Handshake transcript mismatch")


def client_handshake(sock: socket.socket, expected_fingerprint: Optional[str] = None,
                     allow_unpinned: bool = False) -> SecureChannel:
    """Run the client side."""
    n_c = get_random_bytes(NONCE_SIZE)
    hello = _encode({"type": "client_hello", "version": PROTOCOL_VERSION, "nonce": aes_cipher.b64encode(n_c)})
    send_frame(sock, hello)

    server_hello = recv_frame(sock)
    sh = _decode(server_hello, "server_hello")
    if sh.get("version") != PROTOCOL_VERSION:
        raise HandshakeError("Unsupported protocol version")
    n_s = _b64field(sh, "nonce", NONCE_SIZE)
    try:
        server_key = rsa_cipher.import_key(str(sh.get("public_key", "")))
    except rsa_cipher.RSACipherError as exc:
        raise HandshakeError("Invalid server public key") from exc
    fingerprint = rsa_cipher.public_key_fingerprint(server_key)
    if expected_fingerprint:
        if not hmac.compare_digest(normalise_fingerprint(fingerprint), normalise_fingerprint(expected_fingerprint)):
            raise UntrustedServerError("Server key does not match the pinned fingerprint: possible attack")
    elif not allow_unpinned:
        raise UntrustedServerError("No pinned fingerprint for this server")

    server_auth = recv_frame(sock)
    sa = _decode(server_auth, "server_auth")
    signature = _b64field(sa, "signature")
    if not rsa_cipher.verify_signature(server_key, _HS + b"server-auth|" + _h(hello, server_hello), signature):
        raise HandshakeError("Server signature is invalid")

    pre_master = get_random_bytes(PRE_MASTER_SIZE)
    wrapped = rsa_cipher.encrypt_message(server_key, pre_master, label=_HS + _h(hello, server_hello, server_auth))
    key_exchange = _encode({"type": "key_exchange", "wrapped": aes_cipher.b64encode(wrapped)})
    send_frame(sock, key_exchange)

    transcript = _h(hello, server_hello, server_auth, key_exchange)
    k_c2s, k_s2c = _derive_keys(pre_master, n_c, n_s, transcript)
    channel = SecureChannel(sock, k_c2s, k_s2c, b"c2s", b"s2c", transcript, fingerprint)
    _check_finished(channel, transcript)
    channel.send({"type": "finished", "transcript": transcript.hex()})
    return channel


def server_handshake(sock: socket.socket, server_key: RsaKey) -> SecureChannel:
    """Run the server side with the server's RSA private key."""
    hello = recv_frame(sock)
    ch = _decode(hello, "client_hello")
    if ch.get("version") != PROTOCOL_VERSION:
        raise HandshakeError("Unsupported protocol version")
    n_c = _b64field(ch, "nonce", NONCE_SIZE)

    n_s = get_random_bytes(NONCE_SIZE)
    server_hello = _encode({"type": "server_hello", "version": PROTOCOL_VERSION, "nonce": aes_cipher.b64encode(n_s),
                            "public_key": rsa_cipher.export_public_key(server_key).decode("ascii")})
    send_frame(sock, server_hello)
    signature = rsa_cipher.sign_message(server_key, _HS + b"server-auth|" + _h(hello, server_hello))
    server_auth = _encode({"type": "server_auth", "signature": aes_cipher.b64encode(signature)})
    send_frame(sock, server_auth)

    key_exchange = recv_frame(sock)
    kx = _decode(key_exchange, "key_exchange")
    try:
        pre_master = rsa_cipher.decrypt_message(server_key, _b64field(kx, "wrapped"),
                                                label=_HS + _h(hello, server_hello, server_auth))
    except rsa_cipher.RSADecryptionError as exc:
        raise HandshakeError("Key exchange failed") from exc
    if len(pre_master) != PRE_MASTER_SIZE:
        raise HandshakeError("Key exchange failed")

    transcript = _h(hello, server_hello, server_auth, key_exchange)
    k_c2s, k_s2c = _derive_keys(pre_master, n_c, n_s, transcript)
    channel = SecureChannel(sock, k_s2c, k_c2s, b"s2c", b"c2s", transcript)
    channel.send({"type": "finished", "transcript": transcript.hex()})
    _check_finished(channel, transcript)
    return channel
