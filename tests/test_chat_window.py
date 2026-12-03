"""GUI smoke test: two ChatFrames talk through a real server. Skipped if no display."""

import tempfile
import time
import tkinter as tk
import unittest
from pathlib import Path

try:
    import customtkinter as ctk
    from chat_window import ChatFrame
    _root = ctk.CTk()
    _root.destroy()
    HAVE_DISPLAY = True
except (tk.TclError, ImportError):
    HAVE_DISPLAY = False

import rsa_cipher
from authentication import Argon2Params, AuthManager
from database import Database
from networking.client import KnownServers
from networking.server import SuiteServer

FAST = Argon2Params(time_cost=1, memory_cost=8 * 1024, parallelism=1)


@unittest.skipUnless(HAVE_DISPLAY, "no display available")
class TestChatWindow(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        key, _ = rsa_cipher.generate_key_pair(2048)
        auth = AuthManager(Database(Path(self.tmp.name) / "srv.db"), rsa_bits=2048, kdf_params=FAST)
        self.server = SuiteServer(key, auth=auth, port=0).start()
        self.root = ctk.CTk()
        self.root.withdraw()
        known = KnownServers(Path(self.tmp.name) / "known.json")
        self.alice, self.bob = ChatFrame(self.root, known), ChatFrame(self.root, known)

    def tearDown(self):
        self.root.destroy()
        self.server.shutdown()
        self.tmp.cleanup()

    def wait(self, frame):
        deadline = time.time() + 60
        while frame.pending and time.time() < deadline:
            self.root.update()
            time.sleep(0.02)
        self.root.update()
        self.assertEqual(frame.pending, 0)

    def account(self, frame, name):
        frame.port_entry.delete(0, "end")
        frame.port_entry.insert(0, str(self.server.address[1]))
        frame._connect(confirm=lambda fp: True)  # trust on first use
        self.wait(frame)
        self.assertIn("established", frame.status.cget("text"))
        frame.user_entry.insert(0, name)
        frame.pass_entry.insert(0, name + "-password")
        frame._do_register()
        self.wait(frame)
        frame._login()
        self.wait(frame)
        self.assertTrue(frame.client.logged_in, frame.status.cget("text"))

    def test_chat_between_two_windows(self):
        self.account(self.alice, "alice")
        self.assertEqual(self.alice.fp_entry.get(), self.server.fingerprint)  # pinned
        self.account(self.bob, "bob")
        self.alice.recipient_entry.insert(0, "bob")
        self.alice._start_session()
        self.wait(self.alice)
        self.wait(self.alice)
        self.alice.msg_entry.insert(0, "Hello Bob")
        self.alice._send_text()
        self.wait(self.alice)
        self.bob.fetch_now()
        self.wait(self.bob)
        self.assertIn("alice: Hello Bob", self.bob.transcript.get("1.0", "end"))

    def test_rejecting_server_fingerprint_disconnects(self):
        self.alice.port_entry.delete(0, "end")
        self.alice.port_entry.insert(0, str(self.server.address[1]))
        self.alice._connect(confirm=lambda fp: False)
        self.wait(self.alice)
        self.assertIsNone(self.alice.client)


if __name__ == "__main__":
    unittest.main()
