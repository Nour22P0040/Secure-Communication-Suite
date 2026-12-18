import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from crypto_modules.hashing import CHUNK_SIZE, compare_hashes, hash_file, hash_message, verify_hash

# FIPS 180-2 / NIST test vectors for SHA-256
EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
TWO_BLOCK = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
TWO_BLOCK_MSG = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"


class TestHashMessage(unittest.TestCase):
    def test_known_vectors(self):
        self.assertEqual(hash_message(""), EMPTY)
        self.assertEqual(hash_message("abc"), ABC)
        self.assertEqual(hash_message(b"abc"), ABC)
        self.assertEqual(hash_message(bytearray(b"abc")), ABC)
        self.assertEqual(hash_message(TWO_BLOCK_MSG), TWO_BLOCK)

    def test_format_and_unicode(self):
        h = hash_message("مرحبا 🔐")
        self.assertEqual(len(h), 64)
        self.assertEqual(h, h.lower())
        self.assertEqual(h, hashlib.sha256("مرحبا 🔐".encode("utf-8")).hexdigest())

    def test_avalanche(self):
        a, b = hash_message("Transfer 100 EGP"), hash_message("Transfer 900 EGP")
        differing_bits = bin(int(a, 16) ^ int(b, 16)).count("1")
        self.assertGreater(differing_bits, 80)  # about half of 256 bits change

    def test_rejects_non_bytes(self):
        for bad in (None, 123, ["abc"]):
            with self.subTest(bad=bad), self.assertRaises(TypeError):
                hash_message(bad)


class TestVerifyHash(unittest.TestCase):
    def test_match(self):
        self.assertTrue(verify_hash("abc", ABC))
        self.assertTrue(verify_hash(b"abc", ABC.upper()))
        self.assertTrue(verify_hash("abc", f"  {ABC[:32]}\n{ABC[32:]} "))

    def test_modified_message(self):
        self.assertFalse(verify_hash("abd", ABC))
        self.assertFalse(verify_hash("abc ", ABC))
        self.assertFalse(verify_hash("", ABC))

    def test_modified_or_malformed_hash(self):
        flipped = ABC[:-1] + ("0" if ABC[-1] != "0" else "1")
        for bad in (flipped, ABC[:-1], ABC + "0", "z" * 64, "", None, 12345, b"abc"):
            with self.subTest(bad=bad), self.assertNotRaises():
                self.assertFalse(verify_hash("abc", bad))

    def test_compare_hashes(self):
        self.assertTrue(compare_hashes(ABC, ABC.upper()))
        self.assertFalse(compare_hashes(ABC, EMPTY))
        self.assertFalse(compare_hashes(ABC, "not hex"))

    def assertNotRaises(self):
        return _NoRaise(self)


class _NoRaise:
    def __init__(self, tc):
        self.tc = tc

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is not None and not issubclass(exc_type, AssertionError):
            self.tc.fail(f"raised {exc_type.__name__}: {exc}")
        return False


class TestHashFile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name: str, data: bytes) -> Path:
        p = self.dir / name
        p.write_bytes(data)
        return p

    def test_matches_hash_message(self):
        self.assertEqual(hash_file(self.write("empty.bin", b"")), EMPTY)
        self.assertEqual(hash_file(self.write("abc.txt", b"abc")), ABC)
        self.assertEqual(hash_file(str(self.dir / "abc.txt")), ABC)  # str path

    def test_large_file_chunked_with_progress(self):
        data = os.urandom(3 * CHUNK_SIZE + 123)
        path = self.write("big.bin", data)
        calls = []
        digest = hash_file(path, progress=lambda done, total: calls.append((done, total)))
        self.assertEqual(digest, hashlib.sha256(data).hexdigest())
        self.assertEqual(calls[0], (0, len(data)))
        self.assertEqual(calls[-1], (len(data), len(data)))
        self.assertEqual(len(calls), 1 + 4)  # start + 4 chunks
        self.assertEqual([d for d, _ in calls], sorted(d for d, _ in calls))

    def test_chunk_size_does_not_change_result(self):
        data = os.urandom(10_000)
        path = self.write("x.bin", data)
        for size in (1, 7, 4096, 1 << 20):
            with self.subTest(size=size):
                self.assertEqual(hash_file(path, chunk_size=size), hashlib.sha256(data).hexdigest())
        with self.assertRaises(ValueError):
            hash_file(path, chunk_size=0)

    def test_detects_one_byte_change(self):
        data = bytearray(os.urandom(5000))
        original = hash_file(self.write("a.bin", bytes(data)))
        data[2500] ^= 1
        self.assertNotEqual(hash_file(self.write("b.bin", bytes(data))), original)

    def test_missing_file(self):
        with self.assertRaises(OSError):
            hash_file(self.dir / "missing.bin")


if __name__ == "__main__":
    unittest.main()
