"""GUI smoke test: drives HashFrame without user input. Skipped if no display."""

import tempfile
import time
import tkinter as tk
import unittest
from pathlib import Path

try:
    import customtkinter as ctk
    from hashing_window import HashFrame
    _root = ctk.CTk()
    _root.destroy()
    HAVE_DISPLAY = True
except (tk.TclError, ImportError):
    HAVE_DISPLAY = False

ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


@unittest.skipUnless(HAVE_DISPLAY, "no display available")
class TestHashWindow(unittest.TestCase):
    def setUp(self):
        self.root = ctk.CTk()
        self.root.withdraw()
        self.f = HashFrame(self.root)
        self.f.pack()

    def tearDown(self):
        self.root.destroy()

    def test_hash_message(self):
        self.f.msg_box.insert("1.0", "abc")
        self.f._hash_message()
        self.assertEqual(self.f.msg_hash.get(), ABC)

    def test_verify_match_and_mismatch(self):
        f = self.f
        f.recv_box.insert("1.0", "abc")
        f.expected_entry.insert(0, ABC.upper())
        f._verify()
        self.assertIn("MATCH", f.verdict.cget("text"))
        self.assertNotIn("MISMATCH", f.verdict.cget("text"))
        self.assertEqual(f.computed_entry.get(), ABC)

        f.recv_box.insert("end", "!")
        f._verify()
        self.assertIn("MISMATCH", f.verdict.cget("text"))

    def test_hash_file_with_expected(self):
        f = self.f
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "abc.txt"
            path.write_bytes(b"abc")
            f.file_entry.insert(0, str(path))
            f.file_expected.insert(0, ABC)
            f._start_file_hash()
            deadline = time.time() + 10
            while f._busy and time.time() < deadline:
                self.root.update()
                time.sleep(0.01)
        self.assertEqual(f.file_hash.get(), ABC)
        self.assertIn("MATCH", f.status.cget("text"))

    def test_missing_file_reported(self):
        self.f.file_entry.insert(0, "Z:/definitely/missing.bin")
        self.f._start_file_hash()
        self.assertIn("existing file", self.f.status.cget("text"))


if __name__ == "__main__":
    unittest.main()
