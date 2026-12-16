"""GUI smoke test: drives AuthFrame and KMSFrame through an Alice-to-Bob exchange."""

import tempfile
import time
import tkinter as tk
import unittest
from pathlib import Path

try:
    import customtkinter as ctk
    from auth_window import AuthFrame
    from kms_window import KMSFrame
    _root = ctk.CTk()
    _root.destroy()
    HAVE_DISPLAY = True
except (tk.TclError, ImportError):
    HAVE_DISPLAY = False

from app_context import AppContext
from authentication import Argon2Params, AuthManager
from database import Database

FAST = Argon2Params(time_cost=1, memory_cost=8 * 1024, parallelism=1)
PASS = "correct horse battery"


@unittest.skipUnless(HAVE_DISPLAY, "no display available")
class TestAuthKMSWindows(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        auth = AuthManager(Database(Path(self.tmp.name) / "gui.db"), rsa_bits=2048, kdf_params=FAST)
        self.ctx = AppContext(auth=auth)
        self.root = ctk.CTk()
        self.root.withdraw()
        self.auth_page = AuthFrame(self.root, context=self.ctx)
        self.kms_page = KMSFrame(self.root, context=self.ctx)
        self.auth_page.pack()
        self.kms_page.pack()

    def tearDown(self):
        self.root.destroy()
        self.tmp.cleanup()

    def wait(self):
        deadline = time.time() + 60
        while self.auth_page._busy and time.time() < deadline:
            self.root.update()
            time.sleep(0.02)
        self.assertFalse(self.auth_page._busy)

    def register(self, name):
        p = self.auth_page
        for entry, text in ((p.reg_user, name), (p.reg_pass, PASS), (p.reg_pass2, PASS)):
            entry.delete(0, "end")
            entry.insert(0, text)
        p._do_register()
        self.wait()
        self.assertIn("✓", p.status.cget("text"))

    def login(self, name):
        p = self.auth_page
        p.login_user.delete(0, "end")
        p.login_user.insert(0, name)
        p.login_pass.insert(0, PASS)
        p._login()
        self.wait()
        self.assertEqual(self.ctx.session.username, name)

    def test_alice_to_bob(self):
        self.register("alice")
        self.register("bob")
        k = self.kms_page
        k._create()
        self.assertIn("Log in", k.status.cget("text"))  # protected before login

        self.login("alice")
        self.assertIn("alice", k.banner.cget("text"))
        k.recipient_entry.insert(0, "bob")
        k._create()
        self.assertIn("✓", k.status.cget("text"))
        k.plain_box.insert("1.0", "Hello Bob")
        k._encrypt()
        ciphertext = k.msg_box.get("1.0", "end-1c")
        k._export_package()
        package = k.package_box.get("1.0", "end-1c")
        self.assertIn("encrypted_key", package)

        self.auth_page._logout()
        self.assertIsNone(self.ctx.session)
        self.assertIn("Not logged in", k.banner.cget("text"))

        self.login("bob")
        k._receive_package()
        self.assertIn("received", k.status.cget("text"))
        k.msg_box.delete("1.0", "end")
        k.msg_box.insert("1.0", ciphertext)
        k._decrypt()
        self.assertEqual(k.recovered_box.get("1.0", "end-1c"), "Hello Bob")

        k.reason_entry.insert(0, "test")
        k._revoke()
        self.assertIn("revoked", k.status.cget("text"))
        k._decrypt()
        self.assertIn("revoked", k.status.cget("text"))

    def test_password_mismatch(self):
        p = self.auth_page
        p.reg_user.insert(0, "carol")
        p.reg_pass.insert(0, PASS)
        p.reg_pass2.insert(0, PASS + "x")
        p._do_register()
        self.assertIn("do not match", p.status.cget("text"))


if __name__ == "__main__":
    unittest.main()
