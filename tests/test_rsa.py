import unittest

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA

from crypto_modules.rsa_cipher import (
    InvalidRSAKeyError,
    PrivateKeyLoadError,
    RSADecryptionError,
    decrypt_message,
    encrypt_message,
    export_private_key,
    export_public_key,
    generate_key_pair,
    import_key,
    max_plaintext_size,
    public_key_fingerprint,
    sign_message,
    validate_key,
    verify_signature,
)

PASS = "correct horse battery"


def flip(data: bytes, index: int = 0) -> bytes:
    b = bytearray(data)
    b[index] ^= 0x01
    return bytes(b)


class RSATestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bob, cls.bob_pub = generate_key_pair()           # 3072-bit default
        cls.alice, cls.alice_pub = generate_key_pair(2048)


class TestKeyGeneration(RSATestCase):
    def test_default_pair(self):
        self.assertEqual(self.bob.size_in_bits(), 3072)
        self.assertEqual(self.bob.e, 65537)
        self.assertTrue(self.bob.has_private())
        self.assertFalse(self.bob_pub.has_private())
        self.assertEqual(self.bob.publickey(), self.bob_pub)

    def test_2048(self):
        self.assertEqual(self.alice.size_in_bits(), 2048)

    def test_rejects_other_sizes(self):
        for bits in (512, 1024, 4096, "3072", True):
            with self.subTest(bits=bits), self.assertRaises(InvalidRSAKeyError):
                generate_key_pair(bits)

    def test_pairs_are_unique(self):
        self.assertNotEqual(self.bob.n, self.alice.n)


class TestValidateKey(RSATestCase):
    def test_accepts_valid_keys(self):
        self.assertIs(validate_key(self.bob), self.bob)
        self.assertIs(validate_key(self.bob_pub), self.bob_pub)
        self.assertIs(validate_key(self.bob, require_private=True), self.bob)

    def test_rejects_public_when_private_required(self):
        with self.assertRaises(InvalidRSAKeyError):
            validate_key(self.bob_pub, require_private=True)

    def test_rejects_small_and_wrong_types(self):
        for bad in (RSA.generate(1024), b"not a key", "pem", None, 42):
            with self.subTest(bad=type(bad).__name__), self.assertRaises(InvalidRSAKeyError):
                validate_key(bad)


class TestEncryption(RSATestCase):
    def test_roundtrip_str_and_bytes(self):
        for msg in ("Hello Bob", "مرحبا 🔐", b"\x00\xff" * 20, b""):
            with self.subTest(msg=msg):
                ct = encrypt_message(self.bob_pub, msg)
                expected = msg.encode() if isinstance(msg, str) else msg
                self.assertEqual(decrypt_message(self.bob, ct), expected)

    def test_ciphertext_length_and_randomised(self):
        ct1 = encrypt_message(self.bob_pub, b"same")
        ct2 = encrypt_message(self.bob_pub, b"same")
        self.assertEqual(len(ct1), 384)
        self.assertNotEqual(ct1, ct2)  # OAEP is randomised

    def test_encrypt_with_private_key_uses_public_part(self):
        ct = encrypt_message(self.bob, b"x")
        self.assertEqual(decrypt_message(self.bob, ct), b"x")

    def test_size_limit(self):
        self.assertEqual(max_plaintext_size(self.bob_pub), 318)    # 384 - 2*32 - 2
        self.assertEqual(max_plaintext_size(self.alice_pub), 190)  # 256 - 2*32 - 2
        encrypt_message(self.bob_pub, b"a" * 318)
        with self.assertRaises(ValueError):
            encrypt_message(self.bob_pub, b"a" * 319)

    def test_label_must_match(self):
        ct = encrypt_message(self.bob_pub, b"key", label="alice->bob")
        self.assertEqual(decrypt_message(self.bob, ct, label=b"alice->bob"), b"key")
        with self.assertRaises(RSADecryptionError):
            decrypt_message(self.bob, ct)

    def test_interoperates_with_standard_oaep_sha256(self):
        ct = PKCS1_OAEP.new(self.bob_pub, hashAlgo=SHA256).encrypt(b"interop")
        self.assertEqual(decrypt_message(self.bob, ct), b"interop")


class TestDecryptionFailures(RSATestCase):
    def setUp(self):
        self.ct = encrypt_message(self.bob_pub, b"secret")

    def test_wrong_private_key(self):
        ct = encrypt_message(self.alice_pub, b"secret")
        with self.assertRaises(RSADecryptionError):
            decrypt_message(self.alice, flip(ct, 10))
        bob_ct_for_alice_size = encrypt_message(self.bob_pub, b"x")
        with self.assertRaises(RSADecryptionError):
            decrypt_message(self.alice, bob_ct_for_alice_size)  # wrong length for Alice's key

    def test_wrong_key_same_size(self):
        other, _ = generate_key_pair(2048)
        ct = encrypt_message(self.alice_pub, b"secret")
        with self.assertRaises(RSADecryptionError):
            decrypt_message(other, ct)

    def test_tampered_or_malformed_ciphertext(self):
        for bad in (flip(self.ct, 0), flip(self.ct, 200), flip(self.ct, 383), self.ct[:-1], b"", b"\x00" * 384):
            with self.subTest(n=len(bad)), self.assertRaises(RSADecryptionError):
                decrypt_message(self.bob, bad)

    def test_public_key_cannot_decrypt(self):
        with self.assertRaises(InvalidRSAKeyError):
            decrypt_message(self.bob_pub, self.ct)


class TestImportExport(RSATestCase):
    def test_public_pem_roundtrip(self):
        pem = export_public_key(self.bob)  # private key -> only public part exported
        self.assertTrue(pem.startswith(b"-----BEGIN PUBLIC KEY-----"))
        self.assertNotIn(b"PRIVATE", pem)
        key = import_key(pem)
        self.assertFalse(key.has_private())
        self.assertEqual(key, self.bob_pub)
        self.assertEqual(import_key(pem.decode()), self.bob_pub)  # str accepted
        self.assertEqual(import_key(pem, passphrase=PASS), self.bob_pub)  # passphrase ignored

    def test_private_pem_roundtrip(self):
        pem = export_private_key(self.alice, PASS)
        self.assertTrue(pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        key = import_key(pem, PASS)
        self.assertTrue(key.has_private())
        self.assertEqual(key.d, self.alice.d)
        ct = encrypt_message(self.alice_pub, b"after reload")
        self.assertEqual(decrypt_message(key, ct), b"after reload")

    def test_private_export_is_salted(self):
        self.assertNotEqual(export_private_key(self.alice, PASS), export_private_key(self.alice, PASS))

    def test_private_export_requires_strong_passphrase_and_private_key(self):
        for pw in ("", "short", b"1234567"):
            with self.subTest(pw=pw), self.assertRaises(ValueError):
                export_private_key(self.alice, pw)
        with self.assertRaises(InvalidRSAKeyError):
            export_private_key(self.alice_pub, PASS)

    def test_wrong_or_missing_passphrase(self):
        pem = export_private_key(self.alice, PASS)
        for pw in (None, "", "wrong passphrase"):
            with self.subTest(pw=pw), self.assertRaises(PrivateKeyLoadError):
                import_key(pem, pw)

    def test_corrupted_private_key(self):
        pem = bytearray(export_private_key(self.alice, PASS))
        pem[200] = ord("A") if pem[200] != ord("A") else ord("B")
        with self.assertRaises((PrivateKeyLoadError, InvalidRSAKeyError)):
            import_key(bytes(pem), PASS)

    def test_refuses_unencrypted_private_keys(self):
        for pem in (self.alice.export_key(format="PEM"),            # PKCS#1 "RSA PRIVATE KEY"
                    self.alice.export_key(format="PEM", pkcs=8)):   # PKCS#8 "PRIVATE KEY"
            with self.subTest(header=pem[:32]), self.assertRaises(InvalidRSAKeyError):
                import_key(pem, PASS)

    def test_rejects_garbage_and_small_keys(self):
        for bad in (b"", b"hello", b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
                    self.bob_pub.export_key(format="DER"),
                    RSA.generate(1024).publickey().export_key(format="PEM")):
            with self.subTest(bad=bad[:20]), self.assertRaises(InvalidRSAKeyError):
                import_key(bad)


class TestFingerprint(RSATestCase):
    def test_same_for_pair_and_stable(self):
        fp = public_key_fingerprint(self.bob)
        self.assertEqual(fp, public_key_fingerprint(self.bob_pub))
        self.assertEqual(len(fp.replace(":", "")), 64)
        self.assertEqual(public_key_fingerprint(self.bob, short=True), fp[:19])
        self.assertNotEqual(fp, public_key_fingerprint(self.alice))


class TestSignatures(RSATestCase):
    def test_sign_and_verify(self):
        sig = sign_message(self.bob, "handshake transcript")
        self.assertEqual(len(sig), self.bob.size_in_bytes())
        self.assertTrue(verify_signature(self.bob_pub, "handshake transcript", sig))
        self.assertTrue(verify_signature(self.bob, b"handshake transcript", sig))  # private key: public part used

    def test_pss_is_randomised(self):
        self.assertNotEqual(sign_message(self.alice, b"m"), sign_message(self.alice, b"m"))

    def test_rejects_wrong_message_key_or_signature(self):
        sig = sign_message(self.bob, b"message")
        self.assertFalse(verify_signature(self.bob_pub, b"messagE", sig))
        self.assertFalse(verify_signature(self.alice_pub, b"message", sig))
        self.assertFalse(verify_signature(self.bob_pub, b"message", flip(sig)))
        self.assertFalse(verify_signature(self.bob_pub, b"message", sig[:-1]))
        self.assertFalse(verify_signature(self.bob_pub, b"message", b""))

    def test_needs_private_key_to_sign(self):
        with self.assertRaises(InvalidRSAKeyError):
            sign_message(self.bob_pub, b"message")


if __name__ == "__main__":
    unittest.main()
