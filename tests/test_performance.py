"""Performance checks against the non-functional requirements (NFR-3) and typical operation times."""

import os
import tempfile
import time
import unittest
from pathlib import Path

from crypto_modules import aes_cipher
from crypto_modules import rsa_cipher
from authentication import password_manager as pm
from crypto_modules.file_encryption import decrypt_file, encrypt_file

FILE_SIZE = 100 * 1024 * 1024  # 100 MB, as in NFR-3


def timed(fn, *args):
    start = time.perf_counter()
    result = fn(*args)
    return result, time.perf_counter() - start


class TestPerformance(unittest.TestCase):
    def test_nfr3_100mb_file_under_30_seconds(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, enc, dec = (Path(tmp) / n for n in ("data.bin", "data.scs", "data.out"))
            with open(src, "wb") as f:
                for _ in range(FILE_SIZE // (1 << 20)):
                    f.write(os.urandom(1 << 20))
            key = aes_cipher.generate_key()
            _, t_enc = timed(encrypt_file, key, src, enc)
            _, t_dec = timed(decrypt_file, key, enc, dec)
            print(f"\n100 MB encrypt {t_enc:.2f} s, decrypt {t_dec:.2f} s")
            self.assertLess(t_enc, 30)
            self.assertLess(t_dec, 30)
            self.assertEqual(src.stat().st_size, dec.stat().st_size)

    def test_operation_times(self):
        (priv, pub), t_keygen = timed(rsa_cipher.generate_key_pair, 3072)
        _, t_hash = timed(pm.hash_password, "correct horse battery", pm.generate_salt())
        wrapped, t_wrap = timed(rsa_cipher.encrypt_message, pub, aes_cipher.generate_key())
        _, t_unwrap = timed(rsa_cipher.decrypt_message, priv, wrapped)
        sig, t_sign = timed(rsa_cipher.sign_message, priv, b"transcript")
        print(f"\nRSA-3072 keygen {t_keygen:.2f} s, Argon2id (64 MiB) {t_hash:.3f} s, "
              f"OAEP wrap {t_wrap * 1000:.1f} ms, unwrap {t_unwrap * 1000:.1f} ms, PSS sign {t_sign * 1000:.1f} ms")
        self.assertLess(t_hash, 5)
        self.assertLess(t_unwrap, 1)


if __name__ == "__main__":
    unittest.main()
