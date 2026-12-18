"""Unit tests for the Authentication module (authentication/, database/)."""

import sqlite3
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from Crypto.PublicKey.RSA import RsaKey

import authentication
from crypto_modules import rsa_cipher
from authentication import (
    AccountLockedError,
    Argon2Params,
    AuthManager,
    InvalidCredentialsError,
    NotAuthenticatedError,
    PrivateKeyDecryptionError,
    SessionManager,
    UsernameTakenError,
    ValidationError,
)
from authentication import password_manager as pm
from authentication.session_manager import Session
from database import Database, utc_now

FAST = Argon2Params(time_cost=1, memory_cost=8 * 1024, parallelism=1)
PASS = "correct horse battery"


class Clock:
    def __init__(self):
        self.now = utc_now()

    def __call__(self):
        return self.now


def make_auth(path, clock=None) -> AuthManager:
    sessions = SessionManager(clock=clock) if clock else SessionManager()
    return AuthManager(Database(path), sessions, rsa_bits=2048, kdf_params=FAST)


class AuthTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test.db"
        self.clock = Clock()
        self.auth = make_auth(self.db_path, self.clock)

    def tearDown(self):
        self.tmp.cleanup()

    def raw_row(self, username):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            return conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        finally:
            conn.close()


# 1 ------------------------------------------------------------------------
class TestRegistration(AuthTestCase):
    def test_successful_registration(self):
        user = self.auth.register_user("alice", PASS)
        self.assertEqual(user.username, "alice")
        self.assertEqual(len(user.user_id), 32)
        self.assertEqual(user.role, "user")
        self.assertIn("BEGIN PUBLIC KEY", user.public_key)
        self.assertEqual(rsa_cipher.import_key(user.public_key).size_in_bits(), 2048)

    def test_nothing_secret_stored_in_clear(self):
        self.auth.register_user("alice", PASS)
        row = self.raw_row("alice")
        blob = b"".join(bytes(v) if isinstance(v, bytes) else str(v).encode() for v in row)
        self.assertNotIn(PASS.encode(), blob)
        self.assertNotIn(b"PRIVATE KEY", blob)
        self.assertEqual(len(row["password_hash"]), pm.HASH_SIZE)
        self.assertEqual(len(row["password_salt"]), pm.SALT_SIZE)
        self.assertEqual(len(row["private_key_salt"]), pm.SALT_SIZE)
        self.assertNotEqual(row["password_salt"], row["private_key_salt"])
        self.assertEqual(len(row["private_key_nonce"]), 12)
        self.assertEqual(len(row["private_key_tag"]), 16)

    def test_same_password_gives_different_salts_and_hashes(self):
        a = self.auth.register_user("alice", PASS)
        b = self.auth.register_user("bob", PASS)
        self.assertNotEqual(a.password_salt, b.password_salt)
        self.assertNotEqual(a.password_hash, b.password_hash)
        self.assertNotEqual(a.user_id, b.user_id)

    # 2 --------------------------------------------------------------------
    def test_duplicate_username(self):
        self.auth.register_user("alice", PASS)
        for name in ("alice", "ALICE", "Alice"):
            with self.subTest(name=name), self.assertRaises(UsernameTakenError):
                self.auth.register_user(name, "another password")

    def test_unique_constraint_enforced_by_database(self):
        self.auth.register_user("alice", PASS)
        self.auth._find_row = lambda _name: None  # simulate a race: the pre-check misses
        with self.assertRaises(UsernameTakenError):
            self.auth.register_user("alice", "another password")

    def test_input_validation(self):
        bad = [("ab", PASS), ("has space", PASS), ("x" * 33, PASS), (None, PASS),
               ("carol", "short"), ("carol", " " * 10), ("carol", "x" * 1025), ("carolcarol", "CarolCarol"),
               ("carol", None)]
        for username, password in bad:
            with self.subTest(username=username, password=password), self.assertRaises(ValidationError):
                self.auth.register_user(username, password)
        with self.assertRaises(ValidationError):
            self.auth.register_user("carol", PASS, role="root")


# 3-5 ----------------------------------------------------------------------
class TestLogin(AuthTestCase):
    def setUp(self):
        super().setUp()
        self.user = self.auth.register_user("alice", PASS)

    def test_successful_login(self):
        session = self.auth.login_user("alice", PASS)
        self.assertIsInstance(session, Session)
        self.assertEqual(session.user_id, self.user.user_id)
        self.assertEqual(session.username, "alice")
        self.assertIsInstance(session.private_key, RsaKey)
        self.assertTrue(session.private_key.has_private())
        self.assertTrue(self.auth.is_authenticated(session))
        self.assertEqual(self.auth.get_current_user(session).user_id, self.user.user_id)

    def test_login_username_case_insensitive(self):
        self.assertEqual(self.auth.login_user("ALICE", PASS).user_id, self.user.user_id)

    def test_incorrect_password(self):
        for pw in ("wrong password", PASS.upper(), PASS + " ", "", None, "x" * 2000):
            with self.subTest(pw=pw), self.assertRaises(InvalidCredentialsError):
                self.auth.login_user("alice", pw)
        self.assertFalse(self.auth.verify_password("alice", "wrong password"))
        self.assertTrue(self.auth.verify_password("alice", PASS))
        self.assertEqual(self.auth.sessions.active_count(), 0)

    def test_unknown_username(self):
        with self.assertRaises(InvalidCredentialsError) as unknown:
            self.auth.login_user("mallory", PASS)
        with self.assertRaises(InvalidCredentialsError) as wrong:
            self.auth.login_user("alice", "wrong password")
        self.assertEqual(str(unknown.exception), str(wrong.exception))  # no user enumeration
        self.assertFalse(self.auth.verify_password("mallory", PASS))

    def test_sessions_are_independent(self):
        s1 = self.auth.login_user("alice", PASS)
        s2 = self.auth.login_user("alice", PASS)
        self.assertNotEqual(s1.token, s2.token)
        self.auth.logout_user(s1)
        self.assertFalse(self.auth.is_authenticated(s1))
        self.assertTrue(self.auth.is_authenticated(s2))


# 6-7 ----------------------------------------------------------------------
class TestLogoutAndAccess(AuthTestCase):
    def setUp(self):
        super().setUp()
        self.auth.register_user("alice", PASS)

    def test_successful_logout(self):
        session = self.auth.login_user("alice", PASS)
        self.assertTrue(self.auth.logout_user(session))
        self.assertFalse(self.auth.is_authenticated(session))
        self.assertIsNone(session.private_key)
        self.assertFalse(session.active)
        self.assertEqual(session.token, "")
        with self.assertRaises(NotAuthenticatedError):
            self.auth.get_current_user(session)
        self.assertFalse(self.auth.logout_user(session))  # second logout is harmless

    def test_access_without_authentication(self):
        for bogus in (None, "token", object()):
            with self.subTest(bogus=bogus):
                self.assertFalse(self.auth.is_authenticated(bogus))
                with self.assertRaises(NotAuthenticatedError):
                    self.auth.get_current_user(bogus)
                with self.assertRaises(NotAuthenticatedError):
                    self.auth.require_authenticated(bogus)

    def test_forged_session_rejected(self):
        real = self.auth.login_user("alice", PASS)
        forged = Session(token="guess", user_id=real.user_id, username="alice", role="admin",
                         created_at=real.created_at, last_seen=real.last_seen, expires_at=real.expires_at)
        self.assertFalse(self.auth.is_authenticated(forged))
        copy = Session(**{**real.__dict__})  # same token, different object
        self.assertFalse(self.auth.is_authenticated(copy))

    def test_session_from_other_manager_rejected(self):
        other = make_auth(self.db_path)
        session = other.login_user("alice", PASS)
        self.assertFalse(self.auth.is_authenticated(session))

    def test_idle_timeout(self):
        session = self.auth.login_user("alice", PASS)
        self.clock.now += timedelta(minutes=29)
        self.assertTrue(self.auth.is_authenticated(session))  # refreshes idle timer
        self.clock.now += timedelta(minutes=29)
        self.assertTrue(self.auth.is_authenticated(session))
        self.clock.now += timedelta(minutes=31)
        self.assertFalse(self.auth.is_authenticated(session))
        self.assertIsNone(session.private_key)

    def test_absolute_lifetime(self):
        session = self.auth.login_user("alice", PASS)
        for _ in range(17):  # active every 29 min, still ends after 8 h
            self.clock.now += timedelta(minutes=29)
            self.auth.is_authenticated(session)
        self.assertFalse(self.auth.is_authenticated(session))


# 8-9 ----------------------------------------------------------------------
class TestPrivateKeyProtection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.priv, cls.pub = rsa_cipher.generate_key_pair(2048)

    def test_encrypt_decrypt_round_trip(self):
        protected = pm.encrypt_private_key(self.priv, PASS, "user-1", FAST)
        self.assertNotIn(self.priv.export_key(format="DER"), protected.ciphertext)
        key = pm.decrypt_private_key(protected, PASS, "user-1", FAST)
        self.assertEqual(key, self.priv)
        msg = rsa_cipher.encrypt_message(self.pub, b"session key")
        self.assertEqual(rsa_cipher.decrypt_message(key, msg), b"session key")

    def test_fresh_salt_and_nonce_each_time(self):
        a = pm.encrypt_private_key(self.priv, PASS, "user-1", FAST)
        b = pm.encrypt_private_key(self.priv, PASS, "user-1", FAST)
        self.assertNotEqual(a.salt, b.salt)
        self.assertNotEqual(a.nonce, b.nonce)
        self.assertNotEqual(a.ciphertext, b.ciphertext)

    def test_wrong_password(self):
        protected = pm.encrypt_private_key(self.priv, PASS, "user-1", FAST)
        with self.assertRaises(PrivateKeyDecryptionError):
            pm.decrypt_private_key(protected, "wrong password", "user-1", FAST)

    def test_wrong_user_id(self):
        protected = pm.encrypt_private_key(self.priv, PASS, "user-1", FAST)
        with self.assertRaises(PrivateKeyDecryptionError):
            pm.decrypt_private_key(protected, PASS, "user-2", FAST)

    def test_tampering_detected(self):
        p = pm.encrypt_private_key(self.priv, PASS, "user-1", FAST)
        flip = lambda b: bytes([b[0] ^ 1]) + b[1:]
        for bad in (p._replace(ciphertext=flip(p.ciphertext)), p._replace(nonce=flip(p.nonce)),
                    p._replace(tag=flip(p.tag)), p._replace(salt=flip(p.salt)), p._replace(ciphertext=b"")):
            with self.subTest(), self.assertRaises(PrivateKeyDecryptionError):
                pm.decrypt_private_key(bad, PASS, "user-1", FAST)

    def test_kek_independent_of_password_hash(self):
        salt1, salt2 = pm.generate_salt(), pm.generate_salt()
        self.assertNotEqual(pm.hash_password(PASS, salt1, FAST), pm.derive_key(PASS, salt2, FAST))
        self.assertEqual(len(pm.derive_key(PASS, salt2, FAST)), 32)

    def test_default_params_are_rfc9106(self):
        self.assertEqual(pm.DEFAULT_PARAMS, Argon2Params(time_cost=3, memory_cost=65536, parallelism=4))
        self.assertEqual(Argon2Params.from_json(pm.DEFAULT_PARAMS.to_json()), pm.DEFAULT_PARAMS)


class TestCorruptedStoredKey(AuthTestCase):
    def setUp(self):
        super().setUp()
        self.auth.register_user("alice", PASS)
        self.auth.register_user("bob", PASS)

    def _update(self, sql, params):
        conn = sqlite3.connect(self.db_path)
        with conn:
            conn.execute(sql, params)
        conn.close()

    def test_corrupted_ciphertext(self):
        ct = bytearray(self.raw_row("alice")["encrypted_private_key"])
        ct[10] ^= 0xFF
        self._update("UPDATE users SET encrypted_private_key = ? WHERE username = 'alice'", (bytes(ct),))
        with self.assertRaises(PrivateKeyDecryptionError):
            self.auth.login_user("alice", PASS)
        self.assertEqual(self.auth.sessions.active_count(), 0)

    def test_swapped_public_key(self):
        bob_pub = self.raw_row("bob")["public_key"]
        self._update("UPDATE users SET public_key = ? WHERE username = 'alice'", (bob_pub,))
        with self.assertRaises(PrivateKeyDecryptionError):
            self.auth.login_user("alice", PASS)

    def test_private_key_copied_between_users(self):
        bob = self.raw_row("bob")
        self._update("""UPDATE users SET encrypted_private_key = ?, private_key_salt = ?, private_key_nonce = ?,
                        private_key_tag = ? WHERE username = 'alice'""",
                     (bob["encrypted_private_key"], bob["private_key_salt"], bob["private_key_nonce"],
                      bob["private_key_tag"]))
        with self.assertRaises(PrivateKeyDecryptionError):  # AAD binds the key to Alice's user ID
            self.auth.login_user("alice", PASS)


class TestLockout(AuthTestCase):
    def setUp(self):
        super().setUp()
        self.auth.register_user("alice", PASS)

    def test_locks_after_five_failures_and_unlocks_later(self):
        for _ in range(5):
            with self.assertRaises(InvalidCredentialsError):
                self.auth.login_user("alice", "wrong password")
        with self.assertRaises(AccountLockedError):
            self.auth.login_user("alice", PASS)  # even the right password is refused
        self.clock.now += timedelta(minutes=5)
        self.assertEqual(self.auth.login_user("alice", PASS).username, "alice")

    def test_success_resets_counter(self):
        for _ in range(4):
            self.assertFalse(self.auth.verify_password("alice", "wrong password"))
        self.assertTrue(self.auth.verify_password("alice", PASS))
        for _ in range(4):
            self.assertFalse(self.auth.verify_password("alice", "wrong password"))
        self.assertTrue(self.auth.verify_password("alice", PASS))

    def test_unknown_usernames_lock_the_same_way(self):
        for _ in range(5):
            with self.assertRaises(InvalidCredentialsError):
                self.auth.login_user("ghost", "whatever-pass")
        with self.assertRaises(AccountLockedError):
            self.auth.login_user("ghost", "whatever-pass")


class TestRegisterWithKeys(AuthTestCase):
    def test_client_generated_keys(self):
        priv, pub = rsa_cipher.generate_key_pair(2048)
        user_id = "ab" * 16
        protected = pm.encrypt_private_key(priv, PASS, user_id, FAST)
        user = self.auth.register_user_with_keys(user_id, "carol", PASS, pub, protected)
        self.assertEqual(user.user_id, user_id)
        self.assertEqual(self.auth.login_user("carol", PASS).private_key, priv)

    def test_rejects_private_key_and_bad_input(self):
        priv, pub = rsa_cipher.generate_key_pair(2048)
        protected = pm.encrypt_private_key(priv, PASS, "ab" * 16, FAST)
        with self.assertRaises(ValidationError):
            self.auth.register_user_with_keys("ab" * 16, "carol", PASS, priv, protected)  # private key sent
        with self.assertRaises(ValidationError):
            self.auth.register_user_with_keys("not-hex", "carol", PASS, pub, protected)
        with self.assertRaises(ValidationError):
            self.auth.register_user_with_keys("ab" * 16, "carol", PASS, pub, protected._replace(nonce=b"x"))


# 10 -----------------------------------------------------------------------
class TestPersistence(AuthTestCase):
    def test_database_persistence(self):
        user = self.auth.register_user("alice", PASS)
        reopened = make_auth(self.db_path)  # new Database object and session registry
        session = reopened.login_user("alice", PASS)
        self.assertEqual(session.user_id, user.user_id)
        self.assertEqual(reopened.get_user(username="alice").public_key, user.public_key)
        self.assertEqual(reopened.get_public_key(username="alice"), rsa_cipher.import_key(user.public_key))
        with self.assertRaises(UsernameTakenError):
            reopened.register_user("alice", PASS)

    def test_schema_columns(self):
        conn = sqlite3.connect(self.db_path)
        cols = {r[1] for r in conn.execute("PRAGMA table_info(users)")}
        conn.close()
        self.assertTrue({"user_id", "username", "password_hash", "password_salt", "public_key",
                         "encrypted_private_key", "private_key_nonce", "private_key_tag", "private_key_salt",
                         "created_at"} <= cols)


class TestModuleLevelFunctions(AuthTestCase):
    def test_functions_use_default_manager(self):
        authentication.set_auth_manager(self.auth)
        try:
            authentication.register_user("alice", PASS)
            self.assertTrue(authentication.verify_password("alice", PASS))
            session = authentication.login_user("alice", PASS)
            self.assertTrue(authentication.is_authenticated(session))
            self.assertEqual(authentication.get_current_user(session).username, "alice")
            self.assertTrue(authentication.logout_user(session))
            self.assertFalse(authentication.is_authenticated(session))
        finally:
            authentication.set_auth_manager(None)


if __name__ == "__main__":
    unittest.main()
