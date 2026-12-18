"""Unit tests for the Key Management System (key_management/)."""

import sqlite3
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from crypto_modules import aes_cipher
from crypto_modules import rsa_cipher
from authentication import Argon2Params, AuthManager, NotAuthenticatedError, SessionManager, UserNotFoundError
from database import Database, utc_now
from key_management import (
    ALGORITHM,
    DistributionPackage,
    KeyAccessDeniedError,
    KeyExpiredError,
    KeyManager,
    KeyNotFoundError,
    KeyRevokedError,
    KeyRotatedError,
    KeySignatureError,
    KeyUnwrapError,
    UntrustedPublicKeyError,
    build_context,
    distribute_session_key,
    generate_session_key,
    receive_session_key,
)
from key_management.key_distribution import sign_session_key
from key_management.key_generator import KEY_BITS, KEY_SIZE

FAST = Argon2Params(time_cost=1, memory_cost=8 * 1024, parallelism=1)
PASS = "correct horse battery"


class Clock:
    def __init__(self):
        self.now = utc_now()

    def __call__(self):
        return self.now


class KMSTestCase(unittest.TestCase):
    """Alice, Bob, Eve and an admin registered once; fresh sessions per test."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = Path(cls.tmp.name) / "kms.db"
        auth = AuthManager(Database(cls.db_path), rsa_bits=2048, kdf_params=FAST)
        for name in ("alice", "bob", "eve"):
            auth.register_user(name, PASS)
        auth.register_user("admin", PASS, role="admin")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def sql(self, query, params=()):
        """Run one raw query and close the connection (Windows cannot delete an open database)."""
        conn = sqlite3.connect(self.db_path)
        try:
            with conn:
                return conn.execute(query, params).fetchone()
        finally:
            conn.close()

    def setUp(self):
        self.clock = Clock()
        self.auth = AuthManager(Database(self.db_path), SessionManager(clock=self.clock),
                                rsa_bits=2048, kdf_params=FAST)
        self.kms = KeyManager(self.auth, clock=self.clock)
        self.alice = self.auth.login_user("alice", PASS)
        self.bob = self.auth.login_user("bob", PASS)
        self.eve = self.auth.login_user("eve", PASS)


# 1-2 ----------------------------------------------------------------------
class TestKeyGeneration(unittest.TestCase):
    def test_session_key_generation(self):
        keys = {generate_session_key() for _ in range(100)}
        self.assertEqual(len(keys), 100)
        self.assertEqual(ALGORITHM, "AES-256-GCM")

    def test_correct_key_length(self):
        key = generate_session_key()
        self.assertIsInstance(key, bytes)
        self.assertEqual(len(key), KEY_SIZE)
        self.assertEqual(KEY_BITS, 256)
        aes_cipher.validate_key(key)  # usable by the AES module


# 3-4, 11 ------------------------------------------------------------------
class TestWrapping(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bob, cls.bob_pub = rsa_cipher.generate_key_pair(2048)
        cls.eve, _ = rsa_cipher.generate_key_pair(2048)
        cls.ctx = build_context("k1", "alice", "bob", ALGORITHM)

    def test_wrap(self):
        key = generate_session_key()
        wrapped = distribute_session_key(key, self.bob_pub, self.ctx)
        self.assertEqual(len(wrapped), 256)
        self.assertNotIn(key, wrapped)
        self.assertNotEqual(wrapped, distribute_session_key(key, self.bob_pub, self.ctx))  # OAEP is randomised

    def test_unwrap(self):
        key = generate_session_key()
        wrapped = distribute_session_key(key, self.bob_pub, self.ctx)
        self.assertEqual(receive_session_key(wrapped, self.bob, self.ctx), key)

    def test_wrong_context_rejected(self):
        wrapped = distribute_session_key(generate_session_key(), self.bob_pub, self.ctx)
        for ctx in (build_context("k2", "alice", "bob", ALGORITHM), build_context("k1", "eve", "bob", ALGORITHM)):
            with self.subTest(ctx=ctx), self.assertRaises(KeyUnwrapError):
                receive_session_key(wrapped, self.bob, ctx)

    def test_invalid_rsa_private_key(self):
        wrapped = distribute_session_key(generate_session_key(), self.bob_pub, self.ctx)
        with self.assertRaises(KeyUnwrapError):                      # someone else's private key
            receive_session_key(wrapped, self.eve, self.ctx)
        with self.assertRaises(rsa_cipher.InvalidRSAKeyError):       # public key only
            receive_session_key(wrapped, self.bob_pub, self.ctx)
        with self.assertRaises(rsa_cipher.InvalidRSAKeyError):       # not a key at all
            receive_session_key(wrapped, b"not a key", self.ctx)
        with self.assertRaises(KeyUnwrapError):                      # tampered wrap
            receive_session_key(bytes([wrapped[0] ^ 1]) + wrapped[1:], self.bob, self.ctx)

    def test_rejects_bad_session_key(self):
        with self.assertRaises(aes_cipher.InvalidKeyError):
            distribute_session_key(b"short", self.bob_pub, self.ctx)

    def test_context_validation(self):
        with self.assertRaises(ValueError):
            build_context("k|1", "a", "b", ALGORITHM)


# 5-6 ----------------------------------------------------------------------
class TestStorageAndRetrieval(KMSTestCase):
    def test_successful_storage(self):
        record, key = self.kms.create_session(self.alice, "bob")
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM session_keys WHERE key_id = ?", (record.key_id,)).fetchone()
        dump = b"".join(bytes(v) if isinstance(v, bytes) else str(v).encode() for v in row)
        audit_dump = str([tuple(r) for r in conn.execute("SELECT * FROM key_audit_log")]).encode()
        conn.close()
        self.assertEqual(row["owner_id"], self.alice.user_id)
        self.assertEqual(row["recipient_id"], self.bob.user_id)
        self.assertEqual(row["status"], "active")
        self.assertEqual(row["algorithm"], "AES-256-GCM")
        self.assertNotIn(key, dump)                       # raw key never stored
        self.assertNotIn(key.hex().encode(), dump)
        self.assertNotIn(key.hex().encode(), audit_dump)  # nor logged
        self.assertEqual(record.expires_at - record.created_at, timedelta(hours=1))

    def test_successful_retrieval(self):
        record, key = self.kms.create_session(self.alice, "bob")
        self.assertEqual(self.kms.retrieve_session_key(self.bob, record.key_id), key)
        self.assertEqual(self.kms.retrieve_session_key(self.alice, record.key_id), key)

    def test_persists_across_restart(self):
        record, key = self.kms.create_session(self.alice, "bob")
        auth2 = AuthManager(Database(self.db_path), rsa_bits=2048, kdf_params=FAST)
        bob2 = auth2.login_user("bob", PASS)
        self.assertEqual(KeyManager(auth2).retrieve_session_key(bob2, record.key_id), key)

    def test_public_key_lookup(self):
        user = self.auth.get_user(username="bob")
        key = self.kms.get_public_key("bob", expected_fingerprint=user.public_key_fingerprint.upper())
        self.assertEqual(key, self.bob.private_key.publickey())
        with self.assertRaises(UserNotFoundError):
            self.kms.create_session(self.alice, "nobody")

    def test_untrusted_fingerprint_rejected(self):
        eve_fp = self.auth.get_user(username="eve").public_key_fingerprint
        with self.assertRaises(UntrustedPublicKeyError):
            self.kms.create_session(self.alice, "bob", recipient_fingerprint=eve_fp)

    def test_list_keys(self):
        r1, _ = self.kms.create_session(self.alice, "bob")
        r2, _ = self.kms.create_session(self.bob, "alice")
        ids = {s.key_id for s in self.kms.list_keys(self.alice)}
        self.assertTrue({r1.key_id, r2.key_id} <= ids)
        self.assertFalse({r1.key_id, r2.key_id} & {s.key_id for s in self.kms.list_keys(self.eve)})


# 7 ------------------------------------------------------------------------
class TestAccessControl(KMSTestCase):
    def test_unauthorized_retrieval(self):
        record, _ = self.kms.create_session(self.alice, "bob")
        with self.assertRaises(KeyAccessDeniedError):
            self.kms.retrieve_session_key(self.eve, record.key_id)
        with self.assertRaises(KeyAccessDeniedError):
            self.kms.check_key_status(self.eve, record.key_id)
        with self.assertRaises(KeyAccessDeniedError):
            self.kms.revoke_session_key(self.eve, record.key_id, "malicious")
        with self.assertRaises(KeyAccessDeniedError):
            self.kms.rotate_session_key(self.eve, record.key_id)
        actions = [r["action"] for r in self.kms.storage.audit_log(record.key_id)]
        self.assertIn("denied:access", actions)

    def test_unauthenticated_and_logged_out(self):
        record, _ = self.kms.create_session(self.alice, "bob")
        self.auth.logout_user(self.bob)
        for session in (None, self.bob):
            with self.subTest(session=session):
                with self.assertRaises(NotAuthenticatedError):
                    self.kms.retrieve_session_key(session, record.key_id)
                with self.assertRaises(NotAuthenticatedError):
                    self.kms.create_session(session, "alice")

    def test_unknown_key(self):
        with self.assertRaises(KeyNotFoundError):
            self.kms.retrieve_session_key(self.alice, "does-not-exist")

    def test_only_owner_distributes_and_only_recipient_receives(self):
        record, _ = self.kms.create_session(self.alice, "bob")
        with self.assertRaises(KeyAccessDeniedError):
            self.kms.distribute_session_key(self.bob, record.key_id)
        package = self.kms.distribute_session_key(self.alice, record.key_id)
        with self.assertRaises(KeyAccessDeniedError):
            self.kms.receive_session_key(self.alice, package)
        with self.assertRaises(KeyAccessDeniedError):
            self.kms.receive_session_key(self.eve, package)

    def test_swapped_wrap_detected(self):
        """A wrapped key moved to another record fails: the OAEP label binds it to its key ID."""
        r1, _ = self.kms.create_session(self.alice, "bob")
        r2, _ = self.kms.create_session(self.alice, "bob")
        self.sql("UPDATE session_keys SET encrypted_key = ? WHERE key_id = ?", (r1.encrypted_key, r2.key_id))
        with self.assertRaises(KeyUnwrapError):
            self.kms.retrieve_session_key(self.bob, r2.key_id)


# 8-9 ----------------------------------------------------------------------
class TestExpiryAndRevocation(KMSTestCase):
    def test_expired_key_rejected(self):
        record, key = self.kms.create_session(self.alice, "bob", lifetime=timedelta(minutes=5))
        msg = self.kms.encrypt_message(self.alice, record.key_id, "before expiry")
        self.clock.now += timedelta(minutes=5)
        with self.assertRaises(KeyExpiredError):
            self.kms.retrieve_session_key(self.bob, record.key_id)
        with self.assertRaises(KeyExpiredError):
            self.kms.encrypt_message(self.alice, record.key_id, "after expiry")
        with self.assertRaises(KeyExpiredError):
            self.kms.distribute_session_key(self.alice, record.key_id)
        self.assertEqual(self.kms.check_key_status(self.bob, record.key_id).status, "expired")
        # Earlier messages stay readable for the participants.
        self.assertEqual(self.kms.decrypt_message(self.bob, record.key_id, msg), b"before expiry")
        self.assertEqual(self.kms.retrieve_session_key(self.bob, record.key_id, purpose="decrypt"), key)

    def test_invalid_lifetime(self):
        for lifetime in (timedelta(0), timedelta(seconds=-1), timedelta(days=8)):
            with self.subTest(lifetime=lifetime), self.assertRaises(ValueError):
                self.kms.create_session(self.alice, "bob", lifetime=lifetime)

    def test_revoked_key_rejected(self):
        record, _ = self.kms.create_session(self.alice, "bob")
        msg = self.kms.encrypt_message(self.alice, record.key_id, "hi")
        self.clock.now += timedelta(seconds=1)
        status = self.kms.revoke_session_key(self.bob, record.key_id, "device lost")
        self.assertEqual(status.status, "revoked")
        self.assertEqual(status.revocation_reason, "device lost")
        self.assertEqual(status.revoked_at, self.clock.now)
        for purpose in ("encrypt", "decrypt"):
            with self.subTest(purpose=purpose), self.assertRaises(KeyRevokedError):
                self.kms.retrieve_session_key(self.alice, record.key_id, purpose=purpose)
        with self.assertRaises(KeyRevokedError):
            self.kms.decrypt_message(self.bob, record.key_id, msg)
        with self.assertRaises(KeyRevokedError):
            self.kms.rotate_session_key(self.alice, record.key_id)
        with self.assertRaises(KeyRevokedError):
            self.kms.revoke_session_key(self.alice, record.key_id, "again")
        row = self.sql("SELECT status, revoked_by FROM session_keys WHERE key_id = ?", (record.key_id,))
        self.assertEqual(row, ("revoked", self.bob.user_id))

    def test_admin_can_revoke(self):
        record, _ = self.kms.create_session(self.alice, "bob")
        admin = self.auth.login_user("admin", PASS)
        self.assertEqual(self.kms.revoke_session_key(admin, record.key_id, "policy").status, "revoked")
        with self.assertRaises(KeyAccessDeniedError):  # admin can manage, not read keys
            self.kms.retrieve_session_key(admin, record.key_id)

    def test_revoke_reason_required(self):
        record, _ = self.kms.create_session(self.alice, "bob")
        for reason in ("", "   ", "x" * 201):
            with self.subTest(reason=reason), self.assertRaises(ValueError):
                self.kms.revoke_session_key(self.alice, record.key_id, reason)


# 10 -----------------------------------------------------------------------
class TestRotation(KMSTestCase):
    def test_key_rotation(self):
        old, old_key = self.kms.create_session(self.alice, "bob")
        old_msg = self.kms.encrypt_message(self.alice, old.key_id, "old message")
        new, new_key = self.kms.rotate_session_key(self.bob, old.key_id)

        self.assertNotEqual(new.key_id, old.key_id)
        self.assertNotEqual(new_key, old_key)
        self.assertEqual((new.owner_id, new.recipient_id), (old.owner_id, old.recipient_id))
        self.assertEqual(new.replaces, old.key_id)
        old_status = self.kms.check_key_status(self.alice, old.key_id)
        self.assertEqual(old_status.status, "rotated")
        self.assertEqual(old_status.replaced_by, new.key_id)

        with self.assertRaises(KeyRotatedError):  # no new operations on the old key
            self.kms.encrypt_message(self.alice, old.key_id, "new message")
        with self.assertRaises(KeyRotatedError):
            self.kms.rotate_session_key(self.alice, old.key_id)
        self.assertEqual(self.kms.decrypt_message(self.bob, old.key_id, old_msg), b"old message")
        self.assertEqual(self.kms.retrieve_session_key(self.alice, new.key_id), new_key)
        self.assertEqual(self.kms.retrieve_session_key(self.bob, new.key_id), new_key)

    def test_expired_key_can_be_rotated(self):
        old, _ = self.kms.create_session(self.alice, "bob", lifetime=timedelta(minutes=1))
        self.clock.now += timedelta(minutes=2)
        new, key = self.kms.rotate_session_key(self.alice, old.key_id)
        self.assertEqual(self.kms.check_key_status(self.alice, new.key_id).status, "active")

    def test_rotation_is_atomic(self):
        old, _ = self.kms.create_session(self.alice, "bob")
        original = self.kms.storage.set_status

        def fail(*args, **kwargs):
            raise RuntimeError("crash in the middle of rotation")

        self.kms.storage.set_status = fail
        try:
            with self.assertRaises(RuntimeError):
                self.kms.rotate_session_key(self.alice, old.key_id)
        finally:
            self.kms.storage.set_status = original
        self.assertEqual(self.kms.check_key_status(self.alice, old.key_id).status, "active")
        replacements = self.sql("SELECT COUNT(*) FROM session_keys WHERE replaces = ?", (old.key_id,))[0]
        self.assertEqual(replacements, 0)


class TestWrappedKeyAPI(KMSTestCase):
    """The operations the server uses: it handles only wrapped keys."""

    def wraps(self, key_id, key):
        from key_management.key_distribution import wrap_for_participants
        return wrap_for_participants(key, key_id, self.alice.user_id, self.alice.private_key.publickey(),
                                     self.bob.user_id, self.bob.private_key.publickey())

    def sign(self, key_id, key, signer):
        context = build_context(key_id, self.alice.user_id, self.bob.user_id, ALGORITHM)
        return sign_session_key(key, context, signer.user_id, signer.private_key)

    def test_store_and_get_wrapped(self):
        key, key_id = generate_session_key(), "c" * 32
        enc_r, enc_o = self.wraps(key_id, key)
        self.kms.store_wrapped_key(self.alice, key_id, self.bob.user_id, enc_r, enc_o,
                                   self.sign(key_id, key, self.alice))
        record, wrapped = self.kms.get_wrapped_key(self.bob, key_id)
        self.assertEqual(wrapped, enc_r)
        self.assertEqual(receive_session_key(wrapped, self.bob.private_key,
                                             build_context(key_id, self.alice.user_id, self.bob.user_id, ALGORITHM)),
                         key)
        with self.assertRaises(KeyAccessDeniedError):
            self.kms.get_wrapped_key(self.eve, key_id)

    def test_rejects_bad_key_id_and_wrap_size(self):
        key = generate_session_key()
        enc_r, enc_o = self.wraps("d" * 32, key)
        sig = self.sign("d" * 32, key, self.alice)
        with self.assertRaises(ValueError):
            self.kms.store_wrapped_key(self.alice, "not-a-key-id", self.bob.user_id, enc_r, enc_o, sig)
        with self.assertRaises(ValueError):
            self.kms.store_wrapped_key(self.alice, "d" * 32, self.bob.user_id, enc_r[:-1], enc_o, sig)
        with self.assertRaises(ValueError):
            self.kms.store_wrapped_key(self.alice, "d" * 32, self.bob.user_id, enc_r, enc_o, b"")

    def test_key_signed_by_someone_else_rejected(self):
        """A key planted in the database under Alice's name is refused: Alice did not sign it."""
        for n, signer in enumerate((self.eve, self.bob)):  # Bob's signature must not pass as Alice's either
            key, key_id = generate_session_key(), str(n) * 32
            enc_r, enc_o = self.wraps(key_id, key)
            self.kms.store_wrapped_key(self.alice, key_id, self.bob.user_id, enc_r, enc_o,
                                       self.sign(key_id, key, signer))
            with self.subTest(signer=signer.username), self.assertRaises(KeySignatureError):
                self.kms.retrieve_session_key(self.bob, key_id)

    def test_rotate_wrapped(self):
        old, _ = self.kms.create_session(self.alice, "bob")
        new_key, new_id = generate_session_key(), "e" * 32
        enc_r, enc_o = self.wraps(new_id, new_key)
        new = self.kms.rotate_wrapped_key(self.bob, old.key_id, new_id, enc_r, enc_o,
                                          self.sign(new_id, new_key, self.bob))
        self.assertEqual(new.replaces, old.key_id)
        self.assertEqual(self.kms.retrieve_session_key(self.alice, new_id), new_key)
        self.assertEqual(self.kms.check_key_status(self.alice, old.key_id).status, "rotated")


# 12 -----------------------------------------------------------------------
class TestAliceToBob(KMSTestCase):
    def test_complete_distribution(self):
        # 1-3. Alice asks the KMS for a session with Bob: Bob's registered key is looked up and verified.
        bob_fp = self.auth.get_user(username="bob").public_key_fingerprint
        record, alice_key = self.kms.create_session(self.alice, "bob", recipient_fingerprint=bob_fp)
        # 4-5. The key wrapped with Bob's public key (RSA-OAEP) is sent to Bob, e.g. as JSON.
        wire = self.kms.distribute_session_key(self.alice, record.key_id).to_dict()
        self.assertNotIn(alice_key.hex(), str(wire))
        self.assertNotIn(aes_cipher.b64encode(alice_key), str(wire))
        # 6. Bob unwraps it with his private key (unlocked at login).
        bob_key = self.kms.receive_session_key(self.bob, DistributionPackage.from_dict(wire))
        self.assertEqual(bob_key, alice_key)
        # 7. Both use the AES key: Alice encrypts, Bob decrypts, fresh nonce every time.
        m1 = self.kms.encrypt_message(self.alice, record.key_id, "Hi Bob, it's Alice")
        m2 = self.kms.encrypt_message(self.alice, record.key_id, "Hi Bob, it's Alice")
        self.assertNotEqual(m1.nonce, m2.nonce)
        wire_msg = aes_cipher.EncryptedMessage.from_bytes(m1.to_bytes())
        self.assertEqual(self.kms.decrypt_message(self.bob, record.key_id, wire_msg), b"Hi Bob, it's Alice")
        reply = aes_cipher.encrypt_message(bob_key, "Hi Alice", aad="SCS-MSG-v1|" + record.key_id)
        self.assertEqual(self.kms.decrypt_message(self.alice, record.key_id, reply), b"Hi Alice")
        # Eve sees the package but cannot use it.
        with self.assertRaises(KeyAccessDeniedError):
            self.kms.receive_session_key(self.eve, DistributionPackage.from_dict(wire))
        with self.assertRaises(KeyUnwrapError):
            receive_session_key(bytes(record.encrypted_key), self.eve.private_key,
                                build_context(record.key_id, record.owner_id, record.recipient_id, ALGORITHM))

    def test_tampered_package_metadata(self):
        record, _ = self.kms.create_session(self.alice, "bob")
        wire = self.kms.distribute_session_key(self.alice, record.key_id).to_dict()
        wire["owner_id"] = self.eve.user_id
        with self.assertRaises(KeyAccessDeniedError):
            self.kms.receive_session_key(self.bob, DistributionPackage.from_dict(wire))
        with self.assertRaises(KeyUnwrapError):
            DistributionPackage.from_dict({"key_id": "x"})


if __name__ == "__main__":
    unittest.main()
