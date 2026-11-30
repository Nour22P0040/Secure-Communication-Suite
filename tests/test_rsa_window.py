"""GUI smoke test: drives RSAFrame without user input. Skipped if no display."""

import tempfile
import time
import tkinter as tk
import unittest
from pathlib import Path

try:
    import customtkinter as ctk
    from rsa_window import RSAFrame
    _root = ctk.CTk()
    _root.destroy()
    HAVE_DISPLAY = True
except (tk.TclError, ImportError):
    HAVE_DISPLAY = False

from rsa_cipher import generate_key_pair

PASS = "correct horse battery"


@unittest.skipUnless(HAVE_DISPLAY, "no display available")
class TestRSAWindow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.priv, cls.pub = generate_key_pair(2048)

    def setUp(self):
        self.root = ctk.CTk()
        self.root.withdraw()
        self.f = RSAFrame(self.root)
        self.f.pack()
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.root.destroy()
        self.tmp.cleanup()

    def status(self):
        return self.f.status.cget("text")

    def recovered(self):
        return self.f.recovered_box.get("1.0", "end-1c")

    def test_generate_in_background(self):
        f = self.f
        f.size_menu.set("2048")
        f._generate(confirm=False)
        deadline = time.time() + 60
        while f.key is None and time.time() < deadline:
            self.root.update()
            time.sleep(0.02)
        self.assertIsNotNone(f.key)
        self.assertEqual(f.key.size_in_bits(), 2048)
        self.assertIn("BEGIN PUBLIC KEY", f.pub_box.get("1.0", "end-1c"))
        self.assertEqual(f.decrypt_btn.cget("state"), "normal")

    def test_encrypt_decrypt_and_tamper(self):
        f = self.f
        f._set_key(self.priv)
        f.plain_box.insert("1.0", "session key 123")
        f._encrypt()
        self.assertTrue(f.ct_box.get("1.0", "end-1c"))
        f._decrypt()
        self.assertEqual(self.recovered(), "session key 123")
        self.assertIn("✓", self.status())

        ct = f.ct_box.get("1.0", "end-1c")
        f.ct_box.delete("1.0", "end")
        f.ct_box.insert("1.0", ("B" if ct[0] != "B" else "C") + ct[1:])
        f._decrypt()
        self.assertEqual(self.recovered(), "")
        self.assertIn("failed", self.status())

    def test_too_long_plaintext_reported(self):
        self.f._set_key(self.pub)
        self.f.plain_box.insert("1.0", "x" * 191)
        self.f._encrypt()
        self.assertIn("too long", self.status())

    def test_partner_public_key_flow(self):
        """Alice imports Bob's public key and encrypts; Bob imports his private key and decrypts."""
        f = self.f
        pub_path, priv_path = self.dir / "bob_public.pem", self.dir / "bob_private.pem"
        f._set_key(self.priv)
        f._export_file(str(pub_path), private=False)
        f.pass_entry.insert(0, PASS)
        f._export_file(str(priv_path), private=True)
        self.assertTrue(priv_path.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))

        f.pass_entry.delete(0, "end")
        f._import_file(str(pub_path))               # Alice's side
        self.assertFalse(f.key.has_private())
        self.assertEqual(f.decrypt_btn.cget("state"), "disabled")
        self.assertEqual(f.export_priv_btn.cget("state"), "disabled")
        f.plain_box.insert("1.0", "hi Bob")
        f._encrypt()

        f._import_file(str(priv_path))              # Bob's side, no passphrase yet
        self.assertIn("passphrase", self.status())
        f.pass_entry.insert(0, PASS)
        f._import_file(str(priv_path))
        self.assertTrue(f.key.has_private())
        f._decrypt()
        self.assertEqual(self.recovered(), "hi Bob")

    def test_private_export_needs_passphrase(self):
        f = self.f
        f._set_key(self.priv)
        f.pass_entry.insert(0, "short")
        f._export_dialog(private=True)  # rejected before any file dialog opens
        self.assertIn("at least 8", self.status())


if __name__ == "__main__":
    unittest.main()
