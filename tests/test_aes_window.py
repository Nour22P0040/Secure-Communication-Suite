"""GUI smoke test: drives AESFrame without user input. Skipped if no display."""

import tkinter as tk
import unittest

try:
    import customtkinter as ctk
    from aes_window import AESFrame
    _root = ctk.CTk()
    _root.destroy()
    HAVE_DISPLAY = True
except (tk.TclError, ImportError):
    HAVE_DISPLAY = False


@unittest.skipUnless(HAVE_DISPLAY, "no display available")
class TestAESWindow(unittest.TestCase):
    def setUp(self):
        self.root = ctk.CTk()
        self.root.withdraw()
        self.f = AESFrame(self.root)
        self.f.pack()

    def tearDown(self):
        self.root.destroy()

    def recovered(self):
        return self.f.recovered_box.get("1.0", "end-1c")

    def test_encrypt_decrypt_and_tamper(self):
        f = self.f
        f._generate_key()
        f.plain_box.insert("1.0", "Hello Bob")
        f.aad_entry.insert(0, "alice->bob")
        f._encrypt_text()
        self.assertTrue(f.ct_box.get("1.0", "end-1c"))
        self.assertTrue(f.nonce_entry.get())

        f.plain_box.delete("1.0", "end")
        f._decrypt_text()
        self.assertEqual(self.recovered(), "Hello Bob")
        self.assertIn("AUTHENTICATED", f.status.cget("text"))

        f._set_entry(f.tag_entry, "A" * 22 + "==")  # wrong tag
        f._decrypt_text()
        self.assertEqual(self.recovered(), "")
        self.assertIn("INVALID", f.status.cget("text"))

    def test_badge_shows_fingerprint_and_wrong_key_hint(self):
        from aes_cipher import key_fingerprint, b64decode
        f = self.f
        f._generate_key()
        fp = key_fingerprint(b64decode(f.key_entry.get()))
        self.assertIn(fp, f.key_badge.cget("text"))
        f.plain_box.insert("1.0", "x")
        f._encrypt_text()
        f._generate_key(confirm=False)  # key replaced after encrypting
        self.assertNotIn(fp, f.key_badge.cget("text"))
        f._decrypt_text()
        self.assertIn("key fingerprint", f.status.cget("text"))

    def test_bad_key_reported(self):
        self.f._set_entry(self.f.key_entry, "not-a-key")
        self.f._encrypt_text()
        self.assertIn("Key must be", self.f.status.cget("text"))


if __name__ == "__main__":
    unittest.main()
