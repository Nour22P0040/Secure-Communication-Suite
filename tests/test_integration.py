"""Integration tests: a real server and clients over TCP on localhost, all modules together."""

import json
import sqlite3
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from crypto_modules import aes_cipher
from crypto_modules import rsa_cipher
from authentication import (
    AccountLockedError,
    Argon2Params,
    AuthManager,
    InvalidCredentialsError,
    NotAuthenticatedError,
    UsernameTakenError,
    ValidationError,
)
from database import Database, utc_now
from crypto_modules.hashing import hash_message
from key_management import KeyAccessDeniedError, KeyExpiredError, KeyRevokedError, KeyRotatedError, UntrustedPublicKeyError
from key_management.key_distribution import build_context, sign_session_key, wrap_for_participants
from key_management.key_generator import ALGORITHM
from networking.client import KnownContacts, SecureClient, SuiteClient, _signed_message, chat_aad
from networking.secure_channel import UntrustedServerError
from networking.server import SuiteServer

FAST = Argon2Params(time_cost=1, memory_cost=8 * 1024, parallelism=1)
PASSWORDS = {"alice": "alice-password", "bob": "bob-password!", "eve": "eve-password!"}


class IntegrationTestCase(unittest.TestCase):
    """One server with alice, bob and eve registered through the network."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = Path(cls.tmp.name) / "server.db"
        cls.server_key, _ = rsa_cipher.generate_key_pair(2048)
        auth = AuthManager(Database(cls.db_path), rsa_bits=2048, kdf_params=FAST, max_failed_logins=3)
        cls.server = SuiteServer(cls.server_key, auth=auth, port=0).start()
        cls.fingerprint = cls.server.fingerprint
        for name, password in PASSWORDS.items():
            c = cls.connect()
            c.register(name, password)
            c.close()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.tmp.cleanup()

    @classmethod
    def connect(cls) -> SuiteClient:
        host, port = cls.server.address
        return SuiteClient(SecureClient(host, port, expected_fingerprint=cls.fingerprint, timeout=30))

    def login(self, name: str) -> SuiteClient:
        client = self.connect()
        self.addCleanup(client.close)
        client.login(name, PASSWORDS[name])
        return client

    def sql(self, query, params=()):
        conn = sqlite3.connect(self.db_path)
        try:
            with conn:
                return conn.execute(query, params).fetchall()
        finally:
            conn.close()


class TestAccounts(IntegrationTestCase):
    def test_login_and_logout(self):
        alice = self.login("alice")
        self.assertEqual(alice.username, "alice")
        self.assertTrue(alice.private_key.has_private())
        self.assertEqual(alice.conn.request("whoami")["username"], "alice")
        alice.logout()
        self.assertIsNone(alice.private_key)
        with self.assertRaises(NotAuthenticatedError):
            alice.conn.request("whoami")

    def test_wrong_password_and_unknown_user(self):
        c = self.connect()
        self.addCleanup(c.close)
        with self.assertRaises(InvalidCredentialsError):
            c.login("bob", "wrong password")
        with self.assertRaises(InvalidCredentialsError):
            c.login("nobody", "whatever-pass")

    def test_duplicate_and_invalid_registration(self):
        c = self.connect()
        self.addCleanup(c.close)
        with self.assertRaises(UsernameTakenError):
            c.register("ALICE", "another-password")
        with self.assertRaises(ValidationError):
            c.register("x", "another-password")

    def test_lockout_over_network(self):
        c = self.connect()
        self.addCleanup(c.close)
        c.register("mallory", "mallory-password")
        for _ in range(3):
            with self.assertRaises(InvalidCredentialsError):
                c.login("mallory", "wrong guess")
        with self.assertRaises(AccountLockedError):
            c.login("mallory", "mallory-password")  # correct password refused while locked

    def test_requests_without_login_rejected(self):
        c = self.connect()
        self.addCleanup(c.close)
        for op, fields in (("list_keys", {}), ("get_user", {"username": "bob"}), ("fetch_messages", {}),
                           ("get_key", {"key_id": "0" * 32}), ("send_message", {"key_id": "0" * 32,
                                                                                "message_id": "a" * 32,
                                                                                "ciphertext": ""})):
            with self.subTest(op=op), self.assertRaises(NotAuthenticatedError):
                c.conn.request(op, **fields)

    def test_login_proof_without_password_step_rejected(self):
        c = self.connect()
        self.addCleanup(c.close)
        with self.assertRaises(InvalidCredentialsError):
            c.conn.request("login_proof", signature=aes_cipher.b64encode(b"x" * 256))

    def test_forged_login_proof_rejected(self):
        """Knowing the password is not enough: the signature must come from the user's private key."""
        c = self.connect()
        self.addCleanup(c.close)
        c.conn.request("login", username="bob", password=PASSWORDS["bob"])
        forged = rsa_cipher.sign_message(rsa_cipher.generate_key_pair(2048)[0], b"anything")
        with self.assertRaises(InvalidCredentialsError):
            c.conn.request("login_proof", signature=aes_cipher.b64encode(forged))

    def test_registration_without_proof_of_possession_rejected(self):
        c = self.connect()
        self.addCleanup(c.close)
        _, pub = rsa_cipher.generate_key_pair(2048)
        with self.assertRaises(ValidationError):
            c.conn.request("register", user_id="a" * 32, username="trudy", password="trudy-password",
                           public_key=rsa_cipher.export_public_key(pub).decode(), kdf_params=FAST.to_json(),
                           encrypted_private_key="AA==", private_key_salt="AA==", private_key_nonce="AA==",
                           private_key_tag="AA==", proof=aes_cipher.b64encode(b"x" * 256))

    def test_impostor_server(self):
        other_key, _ = rsa_cipher.generate_key_pair(2048)
        impostor = SuiteServer(other_key, auth=self.server.auth, port=0).start()
        self.addCleanup(impostor.shutdown)
        host, port = impostor.address
        with self.assertRaises(UntrustedServerError):
            SecureClient(host, port, expected_fingerprint=self.fingerprint)

    def test_server_never_stores_secrets(self):
        user = self.sql("SELECT * FROM users WHERE username = 'alice'")[0]
        blob = b"".join(v if isinstance(v, bytes) else str(v).encode() for v in user)
        self.assertNotIn(PASSWORDS["alice"].encode(), blob)
        self.assertNotIn(b"PRIVATE KEY", blob)


class TestSecureMessaging(IntegrationTestCase):
    def setUp(self):
        # Tests share one server: start each test with empty mailboxes.
        self.sql("UPDATE messages SET delivered_at = 'test-reset' WHERE delivered_at IS NULL")

    def test_alice_to_bob_chat(self):
        alice, bob = self.login("alice"), self.login("bob")
        bob_fp = alice.lookup_user(username="bob")[0]["fingerprint"]
        key = alice.create_session("bob", recipient_fingerprint=bob_fp)
        self.assertEqual((key["owner"], key["recipient"], key["status"]), ("alice", "bob", "active"))
        alice.send_text(key["key_id"], "Hello Bob")
        alice.send_text(key["key_id"], "Second message")
        received = bob.fetch_messages()
        self.assertEqual([(m.sender, m.kind, m.text) for m in received],
                         [("alice", "text", "Hello Bob"), ("alice", "text", "Second message")])
        self.assertEqual(bob.fetch_messages(), [])  # delivered once
        bob.send_text(key["key_id"], "Hi Alice")
        self.assertEqual([m.text for m in alice.fetch_messages()], ["Hi Alice"])

    def test_file_transfer(self):
        alice, bob = self.login("alice"), self.login("bob")
        key = alice.create_session("bob")
        data = bytes(range(256)) * 4000  # ~1 MB binary
        path = Path(self.tmp.name) / "report.pdf"
        path.write_bytes(data)
        alice.send_file(key["key_id"], path)
        (msg,) = bob.fetch_messages()
        self.assertEqual((msg.kind, msg.file_name, msg.file_data), ("file", "report.pdf", data))

    def test_server_cannot_read_messages_or_keys(self):
        alice = self.login("alice")
        key = alice.create_session("bob")
        alice.send_text(key["key_id"], "top secret plan")
        _, raw_key = alice.get_session_key(key["key_id"])
        ciphertexts = b"".join(r[0] for r in self.sql("SELECT ciphertext FROM messages"))
        wrapped = b"".join(r[0] + r[1] for r in self.sql("SELECT encrypted_key, owner_encrypted_key FROM session_keys"))
        self.assertNotIn(b"top secret plan", ciphertexts)
        self.assertNotIn(raw_key, ciphertexts + wrapped)
        audit = str(self.sql("SELECT * FROM key_audit_log")).encode()
        self.assertNotIn(raw_key.hex().encode(), audit)

    def test_tampered_message_detected(self):
        alice, bob = self.login("alice"), self.login("bob")
        key = alice.create_session("bob")
        alice.send_text(key["key_id"], "pay 100")
        (row_id, ct), = self.sql("SELECT id, ciphertext FROM messages WHERE key_id = ?", (key["key_id"],))
        self.sql("UPDATE messages SET ciphertext = ? WHERE id = ?", (ct[:-1] + bytes([ct[-1] ^ 1]), row_id))
        (msg,) = bob.fetch_messages()
        self.assertEqual(msg.kind, "error")

    def test_message_redirected_by_server_detected(self):
        """The AAD binds sender and recipient: a message re-addressed to Eve fails for her."""
        alice, eve = self.login("alice"), self.login("eve")
        key = alice.create_session("bob")
        alice.send_text(key["key_id"], "for Bob only")
        self.sql("UPDATE messages SET recipient_id = ? WHERE key_id = ?", (eve.user_id, key["key_id"]))
        (msg,) = eve.fetch_messages()
        self.assertEqual(msg.kind, "error")  # Eve cannot get the key, and the AAD names Bob

    def test_replayed_message_detected(self):
        alice, bob = self.login("alice"), self.login("bob")
        key = alice.create_session("bob")
        alice.send_text(key["key_id"], "transfer 100")
        self.assertEqual(bob.fetch_messages()[0].text, "transfer 100")
        self.sql("UPDATE messages SET delivered_at = NULL WHERE key_id = ?", (key["key_id"],))  # server replays
        (msg,) = bob.fetch_messages()
        self.assertEqual(msg.kind, "error")

    def test_third_party_cannot_use_key(self):
        alice, eve = self.login("alice"), self.login("eve")
        key = alice.create_session("bob")
        with self.assertRaises(KeyAccessDeniedError):
            eve.get_session_key(key["key_id"])
        with self.assertRaises(KeyAccessDeniedError):
            eve.send_text(key["key_id"], "spoof")
        with self.assertRaises(KeyAccessDeniedError):
            eve.revoke_key(key["key_id"], "sabotage")

    def test_untrusted_recipient_fingerprint(self):
        alice = self.login("alice")
        eve_fp = alice.lookup_user(username="eve")[0]["fingerprint"]
        with self.assertRaises(UntrustedPublicKeyError):
            alice.create_session("bob", recipient_fingerprint=eve_fp)

    def test_rotation_keeps_old_messages_readable(self):
        alice, bob = self.login("alice"), self.login("bob")
        old = alice.create_session("bob")
        alice.send_text(old["key_id"], "before rotation")
        new = bob.rotate_key(old["key_id"])
        self.assertEqual(new["replaces"], old["key_id"])
        with self.assertRaises(KeyRotatedError):
            alice.send_text(old["key_id"], "after rotation")
        alice.send_text(new["key_id"], "with new key")
        self.assertEqual([m.text for m in bob.fetch_messages()], ["before rotation", "with new key"])

    def test_revoked_key_refused(self):
        alice, bob = self.login("alice"), self.login("bob")
        key = alice.create_session("bob")
        alice.send_text(key["key_id"], "sent before revocation")
        status = bob.revoke_key(key["key_id"], "laptop stolen")
        self.assertEqual((status["status"], status["revocation_reason"]), ("revoked", "laptop stolen"))
        with self.assertRaises(KeyRevokedError):
            alice.send_text(key["key_id"], "after")
        (msg,) = bob.fetch_messages()  # stored message can no longer be decrypted
        self.assertEqual(msg.kind, "error")

    def test_short_lived_key_expires(self):
        alice = self.login("alice")
        key = alice.create_session("bob", lifetime=timedelta(seconds=1))
        self.server.kms.clock = lambda: utc_now() + timedelta(seconds=5)  # five seconds later
        try:
            self.assertEqual(alice.key_status(key["key_id"])["status"], "expired")
            with self.assertRaises(KeyExpiredError):
                alice.send_text(key["key_id"], "too late")
        finally:
            self.server.kms.clock = utc_now

    def test_concurrent_clients(self):
        import threading
        alice = self.login("alice")
        key = alice.create_session("bob")
        errors = []

        def worker(i):
            try:
                c = self.connect()
                c.login("bob", PASSWORDS["bob"])
                c.send_text(key["key_id"], f"msg {i}")
                c.close()
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(sorted(m.text for m in alice.fetch_messages()), [f"msg {i}" for i in range(5)])

    def test_key_and_message_planted_by_server_rejected(self):
        """A malicious server can wrap its own key for both users, but cannot sign it as Alice."""
        alice, bob = self.login("alice"), self.login("bob")
        key, key_id, message_id = aes_cipher.generate_key(), "ab" * 16, "cd" * 16
        pub = {c.user_id: self.server.auth.get_public_key(user_id=c.user_id) for c in (alice, bob)}
        enc_r, enc_o = wrap_for_participants(key, key_id, alice.user_id, pub[alice.user_id],
                                             bob.user_id, pub[bob.user_id])
        context = build_context(key_id, alice.user_id, bob.user_id, ALGORITHM)
        signature = sign_session_key(key, context, alice.user_id, self.server_key)
        record = self.server.kms._new_record(alice.user_id, key_id, bob.user_id, enc_r, enc_o, None,
                                             alice.user_id, signature)
        self.server.kms.store_session_key(record)
        enc = aes_cipher.encrypt_message(key, '{"kind":"text","body":"forged"}',
                                         aad=chat_aad(key_id, alice.user_id, bob.user_id, message_id))
        self.server.messages.add(message_id, key_id, alice.user_id, bob.user_id, enc.to_bytes())
        (msg,) = bob.fetch_messages()
        self.assertEqual(msg.kind, "error")
        self.assertIn("signature", msg.text)
        alice.send_text_to(bob.user_id, "real")  # Alice does not encrypt under the planted key either
        (msg,) = bob.fetch_messages()
        self.assertEqual(msg.text, "real")
        self.assertNotEqual(msg.key_id, key_id)

    def test_recipient_cannot_attribute_own_message_to_sender(self):
        """Both users hold the session key, so only the signature shows who wrote a message."""
        alice, bob = self.login("alice"), self.login("bob")
        key_id = alice.create_session("bob")["key_id"]
        _, key = bob.get_session_key(key_id)
        message_id = "ef" * 16
        aad = chat_aad(key_id, alice.user_id, bob.user_id, message_id)
        digest = hash_message("I owe Bob 100")
        signature = rsa_cipher.sign_message(bob.private_key, _signed_message(aad, "text", "", digest))
        payload = {"kind": "text", "name": "", "body": "I owe Bob 100", "sha256": digest,
                   "signature": aes_cipher.b64encode(signature)}
        enc = aes_cipher.encrypt_message(key, json.dumps(payload), aad=aad)
        self.server.messages.add(message_id, key_id, alice.user_id, bob.user_id, enc.to_bytes())
        (msg,) = bob.fetch_messages()
        self.assertIn("signature is invalid", msg.text)

    def test_changed_public_key_detected(self):
        """Once Bob's key is pinned, the server cannot replace it with another one."""
        contacts = KnownContacts(Path(self.tmp.name) / "contacts.json")
        first = self.login("alice")
        first.contacts = contacts
        bob_id = first.lookup_user(username="bob")[0]["user_id"]
        fake = rsa_cipher.generate_key_pair(2048)[1]
        (pem, fp), = self.sql("SELECT public_key, public_key_fingerprint FROM users WHERE user_id = ?", (bob_id,))
        update = "UPDATE users SET public_key = ?, public_key_fingerprint = ? WHERE user_id = ?"
        self.sql(update, (rsa_cipher.export_public_key(fake).decode(), rsa_cipher.public_key_fingerprint(fake), bob_id))
        try:
            again = self.login("alice")
            again.contacts = KnownContacts(contacts.path)  # reloaded from disk
            with self.assertRaises(UntrustedPublicKeyError):
                again.create_session("bob")
        finally:
            self.sql(update, (pem, fp, bob_id))


class TestConversations(IntegrationTestCase):
    """What the chat pages use: automatic keys, history and receipts."""

    def setUp(self):
        self.sql("DELETE FROM messages")
        self.sql("DELETE FROM session_keys")
        self.alice, self.bob = self.login("alice"), self.login("bob")
        self.bob_id = self.alice.lookup_user(username="bob")[0]["user_id"]

    def test_key_is_created_reused_and_replaced(self):
        first = self.alice.send_text_to(self.bob_id, "one")
        self.assertEqual(self.alice.send_text_to(self.bob_id, "two").key_id, first.key_id)
        self.assertEqual(self.bob.send_text_to(self.alice.user_id, "reply").key_id, first.key_id)
        rotated = self.bob.rotate_key(first.key_id)["key_id"]
        self.assertEqual(self.alice.send_text_to(self.bob_id, "three").key_id, rotated)
        self.bob.revoke_key(rotated, "lost laptop")
        self.assertNotIn(self.alice.send_text_to(self.bob_id, "four").key_id, (first.key_id, rotated))
        self.assertEqual([m.text for m in self.bob.fetch_messages() if m.kind == "text"], ["one", "two", "four"])

    def test_history_after_new_login(self):
        for i in range(60):  # more than one page
            self.alice.send_text_to(self.bob_id, f"m{i}")
        self.bob.fetch_messages()
        self.bob.send_text_to(self.alice.user_id, "answer")
        history = self.login("bob").load_history()
        self.assertEqual([m.text for m in history], [f"m{i}" for i in range(60)] + ["answer"])
        self.assertEqual((history[0].outgoing, history[-1].outgoing), (False, True))
        self.assertEqual({m.peer for m in history}, {"alice"})

    def test_large_messages_fit_the_channel(self):
        path = Path(self.tmp.name) / "big.bin"
        path.write_bytes(b"x" * (7 * 1024 * 1024))
        for _ in range(2):
            self.alice.send_file_to(self.bob_id, path)
        received = self.bob.fetch_messages() + self.bob.fetch_messages()  # one per response
        self.assertEqual([len(m.file_data) for m in received], [7 * 1024 * 1024] * 2)

    def test_receipts(self):
        message_id = self.alice.send_text_to(self.bob_id, "hi").message_id
        self.assertEqual(self.alice.receipts([message_id]), {message_id: "sent"})
        self.bob.fetch_messages()
        self.assertEqual(self.alice.receipts([message_id]), {message_id: "delivered"})
        self.bob.mark_read(self.alice.user_id)
        self.assertEqual(self.alice.receipts([message_id]), {message_id: "read"})
        self.assertEqual(self.login("eve").receipts([message_id]), {})  # only the sender may ask


if __name__ == "__main__":
    unittest.main()
