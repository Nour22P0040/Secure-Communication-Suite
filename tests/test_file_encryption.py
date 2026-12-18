import os
import tempfile
import unittest
from pathlib import Path

from crypto_modules.aes_cipher import TAG_SIZE, DecryptionError, generate_key
from crypto_modules.file_encryption import HEADER_SIZE, NotEncryptedFileError, decrypt_file, encrypt_data, encrypt_file


class TestFileEncryption(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.key = generate_key()
        self.src = self.dir / "plain.bin"
        self.enc = self.dir / "plain.bin.scs"
        self.out = self.dir / "recovered.bin"
        self.data = os.urandom(300_001)  # odd size, many chunks
        self.src.write_bytes(self.data)

    def tearDown(self):
        self._tmp.cleanup()

    def roundtrip(self, chunk_size=4096):
        encrypt_file(self.key, self.src, self.enc, chunk_size=chunk_size)
        decrypt_file(self.key, self.enc, self.out, chunk_size=chunk_size)
        return self.out.read_bytes()

    def assert_no_temp_files(self):
        self.assertEqual([p.name for p in self.dir.glob(".scs-*.tmp")], [])

    def test_roundtrip_multi_chunk(self):
        self.assertEqual(self.roundtrip(chunk_size=1000), self.data)
        self.assert_no_temp_files()

    def test_data_in_memory(self):
        for data in (b"", self.data):
            encrypt_data(self.key, data, self.enc)
            decrypt_file(self.key, self.enc, self.out)
            self.assertEqual(self.out.read_bytes(), data)

    def test_roundtrip_chunk_size_independent(self):
        encrypt_file(self.key, self.src, self.enc, chunk_size=777)
        decrypt_file(self.key, self.enc, self.out, chunk_size=65536)
        self.assertEqual(self.out.read_bytes(), self.data)

    def test_empty_file(self):
        self.src.write_bytes(b"")
        self.assertEqual(self.roundtrip(), b"")
        self.assertEqual(self.enc.stat().st_size, HEADER_SIZE + TAG_SIZE)

    def test_ciphertext_layout_and_randomness(self):
        encrypt_file(self.key, self.src, self.enc)
        first = self.enc.read_bytes()
        self.assertEqual(len(first), HEADER_SIZE + len(self.data) + TAG_SIZE)
        self.assertTrue(first.startswith(b"SCSAES\x01"))
        self.assertNotIn(self.data[:64], first)
        encrypt_file(self.key, self.src, self.enc)
        self.assertNotEqual(first, self.enc.read_bytes())  # fresh nonce per file

    def _tamper_and_expect_failure(self, offset):
        encrypt_file(self.key, self.src, self.enc)
        blob = bytearray(self.enc.read_bytes())
        blob[offset] ^= 0x01
        self.enc.write_bytes(bytes(blob))
        with self.assertRaises(DecryptionError):
            decrypt_file(self.key, self.enc, self.out)
        self.assertFalse(self.out.exists(), "no output may be written for tampered input")
        self.assert_no_temp_files()

    def test_tampered_body(self):
        self._tamper_and_expect_failure(HEADER_SIZE + 150_000)

    def test_tampered_nonce(self):
        self._tamper_and_expect_failure(HEADER_SIZE - 1)

    def test_tampered_tag(self):
        self._tamper_and_expect_failure(-1)

    def test_tampered_version(self):
        self._tamper_and_expect_failure(6)

    def test_truncated_file(self):
        encrypt_file(self.key, self.src, self.enc)
        self.enc.write_bytes(self.enc.read_bytes()[:-100])
        with self.assertRaises(DecryptionError):
            decrypt_file(self.key, self.enc, self.out)
        self.assertFalse(self.out.exists())

    def test_wrong_key_leaves_existing_output_untouched(self):
        encrypt_file(self.key, self.src, self.enc)
        self.out.write_bytes(b"previous content")
        with self.assertRaises(DecryptionError):
            decrypt_file(generate_key(), self.enc, self.out)
        self.assertEqual(self.out.read_bytes(), b"previous content")

    def test_not_an_encrypted_file(self):
        with self.assertRaises(NotEncryptedFileError):
            decrypt_file(self.key, self.src, self.out)
        (self.dir / "tiny").write_bytes(b"abc")
        with self.assertRaises(NotEncryptedFileError):
            decrypt_file(self.key, self.dir / "tiny", self.out)
        self.assertFalse(self.out.exists())

    def test_wrong_key_is_not_reported_as_wrong_format(self):
        encrypt_file(self.key, self.src, self.enc)
        with self.assertRaises(DecryptionError) as cm:
            decrypt_file(generate_key(), self.enc, self.out)
        self.assertNotIsInstance(cm.exception, NotEncryptedFileError)

    def test_text_mode_copy_is_detected(self):
        encrypt_file(self.key, self.src, self.enc)
        self.enc.write_bytes(self.enc.read_bytes().replace(b"\n", b"\r\n"))
        with self.assertRaises(DecryptionError):
            decrypt_file(self.key, self.enc, self.out)

    def test_same_input_and_output_rejected(self):
        with self.assertRaises(ValueError):
            encrypt_file(self.key, self.src, self.src)
        self.assertEqual(self.src.read_bytes(), self.data)

    def test_missing_input(self):
        with self.assertRaises(FileNotFoundError):
            encrypt_file(self.key, self.dir / "nope", self.enc)

    def test_progress_reaches_total(self):
        calls = []
        encrypt_file(self.key, self.src, self.enc, chunk_size=50_000, progress=lambda d, t: calls.append((d, t)))
        self.assertEqual(calls[-1], (len(self.data), len(self.data)))
        self.assertEqual(len(calls), 7)  # ceil(300001 / 50000)
        calls.clear()
        decrypt_file(self.key, self.enc, self.out, chunk_size=50_000, progress=lambda d, t: calls.append((d, t)))
        self.assertEqual(calls[-1], (len(self.data), len(self.data)))


if __name__ == "__main__":
    unittest.main()
