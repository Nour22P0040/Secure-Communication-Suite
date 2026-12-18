"""Unit and security tests for the secure channel (networking/secure_channel.py)."""

import socket
import threading
import unittest

from Crypto.Random import get_random_bytes

from crypto_modules import aes_cipher
from crypto_modules import rsa_cipher
from networking.secure_channel import (
    MAX_FRAME_SIZE,
    ChannelError,
    HandshakeError,
    SecureChannel,
    UntrustedServerError,
    _encode,
    client_handshake,
    recv_frame,
    send_frame,
    server_handshake,
)


class ChannelTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server_key, cls.server_pub = rsa_cipher.generate_key_pair(2048)
        cls.other_key, _ = rsa_cipher.generate_key_pair(2048)
        cls.fp = rsa_cipher.public_key_fingerprint(cls.server_pub)

    def handshake(self, server_key=None, **client_kwargs):
        """Run both sides over a socket pair; returns (client_channel, server_channel_or_exception)."""
        c, s = socket.socketpair()
        c.settimeout(10)
        s.settimeout(10)
        result = {}

        def serve():
            try:
                result["server"] = server_handshake(s, server_key or self.server_key)
            except Exception as exc:  # noqa: BLE001 - reported to the test
                result["server"] = exc
                s.close()

        t = threading.Thread(target=serve)
        t.start()
        try:
            client = client_handshake(c, **client_kwargs)
        except Exception:
            c.close()
            t.join()
            raise
        t.join()
        self.addCleanup(client.close)
        if isinstance(result["server"], SecureChannel):
            self.addCleanup(result["server"].close)
        return client, result["server"]


class TestHandshake(ChannelTestCase):
    def test_successful_handshake_and_messages(self):
        client, server = self.handshake(expected_fingerprint=self.fp)
        self.assertIsInstance(server, SecureChannel)
        self.assertEqual(client.transcript_hash, server.transcript_hash)
        self.assertEqual(client.peer_fingerprint, self.fp)
        client.send({"op": "ping", "n": 1})
        self.assertEqual(server.recv(), {"op": "ping", "n": 1})
        server.send({"ok": True})
        self.assertEqual(client.recv(), {"ok": True})

    def test_every_handshake_gives_new_keys(self):
        c1, _ = self.handshake(expected_fingerprint=self.fp)
        c2, _ = self.handshake(expected_fingerprint=self.fp)
        self.assertNotEqual(c1.transcript_hash, c2.transcript_hash)
        self.assertNotEqual(c1._send_key, c2._send_key)
        self.assertNotEqual(c1._send_key, c1._recv_key)  # one key per direction

    def test_fingerprint_format_is_flexible(self):
        self.handshake(expected_fingerprint=self.fp.upper().replace(":", " "))

    def test_impostor_server_rejected(self):
        """Man in the middle: a server with a different key fails the pinned fingerprint."""
        with self.assertRaises(UntrustedServerError):
            self.handshake(server_key=self.other_key, expected_fingerprint=self.fp)

    def test_unpinned_requires_explicit_opt_in(self):
        with self.assertRaises(UntrustedServerError):
            self.handshake()
        client, _ = self.handshake(allow_unpinned=True)
        self.assertEqual(client.peer_fingerprint, self.fp)

    def test_forged_server_signature_rejected(self):
        """An attacker replays the real server's public key but cannot sign the fresh nonces."""
        c, s = socket.socketpair()
        c.settimeout(10)
        s.settimeout(10)

        def fake_server():
            recv_frame(s)
            send_frame(s, _encode({"type": "server_hello", "version": 1,
                                   "nonce": aes_cipher.b64encode(get_random_bytes(32)),
                                   "public_key": rsa_cipher.export_public_key(self.server_pub).decode()}))
            send_frame(s, _encode({"type": "server_auth", "signature": aes_cipher.b64encode(
                rsa_cipher.sign_message(self.other_key, b"anything"))}))

        t = threading.Thread(target=fake_server)
        t.start()
        with self.assertRaises(HandshakeError):
            client_handshake(c, self.fp)
        t.join()
        c.close()
        s.close()

    def test_malformed_handshake_rejected(self):
        c, s = socket.socketpair()
        s.settimeout(10)
        send_frame(c, b"not json")
        with self.assertRaises(HandshakeError):
            server_handshake(s, self.server_key)
        c.close()
        s.close()


class TestRecordLayer(ChannelTestCase):
    """The test acts as the network between client and server, so it can replay, reorder and modify records."""

    def setUp(self):
        k1, k2 = aes_cipher.generate_key(), aes_cipher.generate_key()
        self.c_out, self.net_in = socket.socketpair()      # client -> network
        self.net_out, self.s_in = socket.socketpair()      # network -> server
        for sock in (self.c_out, self.net_in, self.net_out, self.s_in):
            sock.settimeout(5)
            self.addCleanup(sock.close)
        self.client = SecureChannel(self.c_out, k1, k2, b"c2s", b"s2c", b"t")
        self.server = SecureChannel(self.s_in, k2, k1, b"s2c", b"c2s", b"t")

    def intercept(self) -> bytes:
        return recv_frame(self.net_in)

    def deliver(self, frame: bytes) -> None:
        send_frame(self.net_out, frame)

    def test_records_in_order(self):
        for i in range(3):
            self.client.send({"n": i})
            self.deliver(self.intercept())
            self.assertEqual(self.server.recv(), {"n": i})

    def test_ciphertext_hides_content(self):
        self.client.send({"secret": "attack at dawn"})
        self.assertNotIn(b"attack at dawn", self.intercept())

    def test_replay_rejected(self):
        self.client.send({"op": "transfer", "amount": 100})
        frame = self.intercept()
        self.deliver(frame)
        self.server.recv()
        self.deliver(frame)  # same record again
        with self.assertRaisesRegex(ChannelError, "sequence"):
            self.server.recv()
        self.assertTrue(self.server.closed)

    def test_reordering_rejected(self):
        self.client.send({"n": 0})
        self.client.send({"n": 1})
        first, second = self.intercept(), self.intercept()
        self.deliver(second)
        with self.assertRaisesRegex(ChannelError, "sequence"):
            self.server.recv()

    def test_dropped_record_detected(self):
        self.client.send({"n": 0})
        self.client.send({"n": 1})
        self.intercept()                      # record 0 dropped
        self.deliver(self.intercept())
        with self.assertRaises(ChannelError):
            self.server.recv()

    def test_tampering_rejected(self):
        self.client.send({"amount": 100})
        frame = bytearray(self.intercept())
        frame[-20] ^= 0x01                    # flip one ciphertext bit
        self.deliver(bytes(frame))
        with self.assertRaisesRegex(ChannelError, "authentication"):
            self.server.recv()

    def test_tampered_sequence_number_rejected(self):
        self.client.send({"n": 0})
        frame = bytearray(self.intercept())
        frame[7] = 5                          # claims to be record 5
        self.deliver(bytes(frame))
        with self.assertRaises(ChannelError):
            self.server.recv()

    def test_reflection_rejected(self):
        """A client record sent back to the client fails: each direction has its own key and label."""
        self.client.send({"n": 0})
        frame = self.intercept()
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        reflected = SecureChannel(b, self.client._recv_key, self.client._send_key, b"x", b"s2c", b"t")
        send_frame(a, frame)
        with self.assertRaises(ChannelError):
            reflected.recv()

    def test_non_json_payload_rejected(self):
        self.client.send_bytes(b"\xff\xfe")
        self.deliver(self.intercept())
        with self.assertRaises(ChannelError):
            self.server.recv()

    def test_oversized_frame_rejected(self):
        self.net_out.sendall((MAX_FRAME_SIZE + 1).to_bytes(4, "big"))
        with self.assertRaisesRegex(ChannelError, "too large"):
            self.server.recv()


if __name__ == "__main__":
    unittest.main()
