import queue
import unittest

from crypto_modules.aes_cipher import EncryptedMessage, InvalidKeyError, decrypt_message, encrypt_message, generate_key
from crypto_modules.encryption_worker import STOP, DecryptionWorker, EncryptionWorker


def drain(q, timeout=5):
    """Collect results until the STOP sentinel arrives."""
    out = []
    while (item := q.get(timeout=timeout)) is not STOP:
        out.append(item)
    return out


class TestEncryptionWorker(unittest.TestCase):
    def setUp(self):
        self.key = generate_key()
        self.inq, self.outq = queue.Queue(), queue.Queue()

    def test_many_messages_fresh_nonce_each(self):
        w = EncryptionWorker(self.inq, self.outq, self.key)
        w.start()
        msgs = [f"message {i}".encode() for i in range(100)]
        for m in msgs:
            self.inq.put(m)
        self.inq.put(STOP)
        results = drain(self.outq)
        w.join(timeout=5)
        self.assertFalse(w.is_alive())

        self.assertEqual([r.seq for r in results], list(range(100)))
        self.assertTrue(all(r.ok for r in results))
        self.assertEqual(len({r.value.nonce for r in results}), 100)
        for m, r in zip(msgs, results):
            self.assertIsInstance(r.value, EncryptedMessage)
            self.assertEqual(decrypt_message(self.key, *r.value), m)

    def test_aad_items(self):
        w = EncryptionWorker(self.inq, self.outq, self.key)
        w.start()
        self.inq.put((b"hi", b"hdr"))
        self.inq.put(STOP)
        [r] = drain(self.outq)
        self.assertEqual(decrypt_message(self.key, *r.value, aad=b"hdr"), b"hi")

    def test_bad_item_does_not_kill_thread(self):
        w = EncryptionWorker(self.inq, self.outq, self.key)
        w.start()
        self.inq.put(12345)
        self.inq.put(b"still works")
        self.inq.put(STOP)
        bad, good = drain(self.outq)
        self.assertFalse(bad.ok)
        self.assertIn("Invalid input", bad.error)
        self.assertTrue(good.ok)

    def test_task_done_allows_queue_join(self):
        w = EncryptionWorker(self.inq, self.outq, self.key)
        w.start()
        for _ in range(5):
            self.inq.put(b"x")
        self.inq.join()  # would hang without task_done()
        self.inq.put(STOP)
        w.join(timeout=5)

    def test_skeleton_compatible_constructor(self):
        w = EncryptionWorker(self.inq, self.outq)  # no key: generates one like the skeleton
        self.assertEqual(len(w.key), 32)
        self.assertIs(w.plaintext_queue, self.inq)
        self.assertIs(w.ciphertext_queue, self.outq)

    def test_invalid_key_rejected(self):
        with self.assertRaises(InvalidKeyError):
            EncryptionWorker(self.inq, self.outq, b"short")


class TestDecryptionWorker(unittest.TestCase):
    def test_pipeline_encrypt_then_decrypt(self):
        key = generate_key()
        q_plain, q_cipher, q_out = queue.Queue(), queue.Queue(), queue.Queue()
        enc = EncryptionWorker(q_plain, q_cipher, key)

        # Glue: the encryption worker outputs WorkerResult; the decryption worker
        # takes EncryptedMessage, so unwrap here (protocol.py will do this later).
        enc.start()
        for i in range(20):
            q_plain.put(f"m{i}".encode())
        q_plain.put(STOP)
        packages = [r.value for r in drain(q_cipher)]

        q_mid = queue.Queue()
        dec = DecryptionWorker(q_mid, q_out, key)
        dec.start()
        for p in packages:
            q_mid.put(p)
        q_mid.put(STOP)
        results = drain(q_out)
        self.assertEqual([r.value for r in results], [f"m{i}".encode() for i in range(20)])

    def test_tampered_message_reported_not_raised(self):
        key = generate_key()
        inq, outq = queue.Queue(), queue.Queue()
        dec = DecryptionWorker(inq, outq, key)
        dec.start()
        good = encrypt_message(key, b"ok")
        bad = good._replace(tag=bytes(16))
        inq.put(bad)
        inq.put((encrypt_message(key, b"with aad", aad=b"h"), b"h"))
        inq.put(good)
        inq.put("garbage")
        inq.put(STOP)
        r_bad, r_aad, r_good, r_garbage = drain(outq)
        self.assertFalse(r_bad.ok)
        self.assertIn("Decryption failed", r_bad.error)
        self.assertEqual(r_aad.value, b"with aad")
        self.assertEqual(r_good.value, b"ok")
        self.assertFalse(r_garbage.ok)

    def test_requires_key(self):
        with self.assertRaises(ValueError):
            DecryptionWorker(queue.Queue(), queue.Queue(), None)


if __name__ == "__main__":
    unittest.main()
