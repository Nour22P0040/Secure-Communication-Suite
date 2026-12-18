import unittest

from Crypto.Cipher import AES

from crypto_modules.aes_cipher import (
    KEY_SIZE,
    NONCE_SIZE,
    TAG_SIZE,
    DecryptionError,
    EncryptedMessage,
    InvalidKeyError,
    b64decode,
    b64encode,
    decrypt_message,
    encrypt_message,
    generate_key,
    key_fingerprint,
    validate_key,
)


def flip(data: bytes, index: int = 0) -> bytes:
    b = bytearray(data)
    b[index] ^= 0x01
    return bytes(b)


class TestKeys(unittest.TestCase):
    def test_generate_key_is_256_bit_and_random(self):
        k1, k2 = generate_key(), generate_key()
        self.assertEqual(len(k1), KEY_SIZE)
        self.assertNotEqual(k1, k2)

    def test_validate_key_accepts_bytes_like(self):
        k = generate_key()
        self.assertEqual(validate_key(k), k)
        self.assertEqual(validate_key(bytearray(k)), k)
        self.assertIsInstance(validate_key(memoryview(k)), bytes)

    def test_validate_key_rejects_bad_keys(self):
        for bad in (b"", b"x" * 16, b"x" * 24, b"x" * 31, b"x" * 33, "x" * 32, None, 123):
            with self.subTest(bad=bad), self.assertRaises(InvalidKeyError):
                validate_key(bad)

    def test_invalid_key_error_is_value_error(self):
        with self.assertRaises(ValueError):
            validate_key(b"short")

    def test_key_fingerprint(self):
        k = generate_key()
        fp = key_fingerprint(k)
        self.assertRegex(fp, r"^[0-9a-f]{4}-[0-9a-f]{4}$")
        self.assertEqual(fp, key_fingerprint(bytearray(k)))
        self.assertNotEqual(fp, key_fingerprint(generate_key()))
        self.assertNotIn(fp.replace("-", ""), k.hex())
        with self.assertRaises(InvalidKeyError):
            key_fingerprint(b"short")

    def test_encrypt_rejects_invalid_key(self):
        with self.assertRaises(InvalidKeyError):
            encrypt_message(b"x" * 16, b"data")


class TestEncryptDecrypt(unittest.TestCase):
    def setUp(self):
        self.key = generate_key()

    def test_roundtrip_various_lengths(self):
        for msg in (b"", b"a", b"hello world", bytes(range(256)) * 4000):
            with self.subTest(length=len(msg)):
                self.assertEqual(decrypt_message(self.key, *encrypt_message(self.key, msg)), msg)

    def test_str_is_utf8_encoded(self):
        pkg = encrypt_message(self.key, "مرحبا Bob ✓")
        self.assertEqual(decrypt_message(self.key, *pkg).decode("utf-8"), "مرحبا Bob ✓")

    def test_output_shape(self):
        ct, nonce, tag = encrypt_message(self.key, b"x" * 100)
        self.assertEqual(len(ct), 100)  # GCM is a stream mode: no padding
        self.assertEqual(len(nonce), NONCE_SIZE)
        self.assertEqual(len(tag), TAG_SIZE)

    def test_fresh_nonce_every_message(self):
        packages = [encrypt_message(self.key, b"same message") for _ in range(200)]
        self.assertEqual(len({p.nonce for p in packages}), 200)
        self.assertEqual(len({p.ciphertext for p in packages}), 200)

    def test_wrong_key_rejected(self):
        pkg = encrypt_message(self.key, b"secret")
        with self.assertRaises(DecryptionError):
            decrypt_message(generate_key(), *pkg)

    def test_any_modification_rejected(self):
        ct, nonce, tag = encrypt_message(self.key, b"transfer 100 EGP to Bob")
        cases = {
            "ciphertext": (flip(ct, 5), nonce, tag),
            "nonce": (ct, flip(nonce), tag),
            "tag": (ct, nonce, flip(tag, 15)),
            "truncated ciphertext": (ct[:-1], nonce, tag),
            "short tag": (ct, nonce, tag[:12]),
            "short nonce": (ct, nonce[:8], tag),
        }
        for name, args in cases.items():
            with self.subTest(name), self.assertRaises(DecryptionError):
                decrypt_message(self.key, *args)

    def test_aad_is_authenticated(self):
        pkg = encrypt_message(self.key, b"hi", aad=b"alice->bob #1")
        self.assertEqual(decrypt_message(self.key, *pkg, aad=b"alice->bob #1"), b"hi")
        self.assertEqual(decrypt_message(self.key, *pkg, aad="alice->bob #1"), b"hi")
        for bad_aad in (None, b"alice->bob #2", b""):
            with self.subTest(aad=bad_aad), self.assertRaises(DecryptionError):
                decrypt_message(self.key, *pkg, aad=bad_aad)

    def test_aad_added_at_decrypt_only_is_rejected(self):
        pkg = encrypt_message(self.key, b"hi")
        with self.assertRaises(DecryptionError):
            decrypt_message(self.key, *pkg, aad=b"x")

    def test_error_message_is_generic(self):
        pkg = encrypt_message(self.key, b"secret")
        with self.assertRaises(DecryptionError) as cm:
            decrypt_message(generate_key(), *pkg)
        self.assertNotIn(b64encode(self.key), str(cm.exception))
        self.assertNotIn("secret", str(cm.exception))

    def test_plaintext_type_checked(self):
        with self.assertRaises(TypeError):
            encrypt_message(self.key, 12345)


class TestKnownAnswer(unittest.TestCase):
    """AES-256-GCM test case 16 from McGrew & Viega, 'The GCM Mode of Operation'."""

    KEY = bytes.fromhex("feffe9928665731c6d6a8f9467308308" * 2)
    IV = bytes.fromhex("cafebabefacedbaddecaf888")
    PT = bytes.fromhex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
    AAD = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    CT = bytes.fromhex(
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
        "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662")
    TAG = bytes.fromhex("76fc6ece0f4e1768cddf8853bb2d551b")

    def test_decrypt_known_vector(self):
        self.assertEqual(decrypt_message(self.KEY, self.CT, self.IV, self.TAG, aad=self.AAD), self.PT)

    def test_known_vector_tampered_tag(self):
        with self.assertRaises(DecryptionError):
            decrypt_message(self.KEY, self.CT, self.IV, flip(self.TAG), aad=self.AAD)


class TestSerialisation(unittest.TestCase):
    def setUp(self):
        self.key = generate_key()
        self.pkg = encrypt_message(self.key, b"payload")

    def test_bytes_roundtrip(self):
        blob = self.pkg.to_bytes()
        self.assertEqual(len(blob), NONCE_SIZE + len(b"payload") + TAG_SIZE)
        self.assertEqual(EncryptedMessage.from_bytes(blob), self.pkg)

    def test_dict_roundtrip(self):
        d = self.pkg.to_dict()
        self.assertTrue(all(isinstance(v, str) for v in d.values()))
        self.assertEqual(decrypt_message(self.key, *EncryptedMessage.from_dict(d)), b"payload")

    def test_malformed_inputs(self):
        with self.assertRaises(DecryptionError):
            EncryptedMessage.from_bytes(b"too short")
        with self.assertRaises(DecryptionError):
            EncryptedMessage.from_dict({"ciphertext": "!!", "nonce": "", "tag": ""})
        with self.assertRaises(DecryptionError):
            EncryptedMessage.from_dict({"nonce": "AAAA"})

    def test_b64_strict(self):
        self.assertEqual(b64decode(" aGk= \n"), b"hi")
        with self.assertRaises(ValueError):
            b64decode("not base64!")


class TestSkeletonFlaw(unittest.TestCase):
    """Shows why the course skeleton (one EAX cipher object for all messages) fails."""

    def test_reusing_one_cipher_object_breaks_on_second_message(self):
        cipher = AES.new(generate_key(), AES.MODE_EAX)
        cipher.encrypt_and_digest(b"first message")
        with self.assertRaises(TypeError):
            cipher.encrypt_and_digest(b"second message")


if __name__ == "__main__":
    unittest.main()
