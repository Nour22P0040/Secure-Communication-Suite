"""GUI tests: two complete applications (login, chats, keys) talk through a real server."""

import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from gui import chat_window
from crypto_modules import rsa_cipher
from gui.app_context import AppContext
from authentication import Argon2Params, AuthManager
from database import Database
from gui_root import clear_root, get_root
from main import PAGES, Shell
from networking.client import KnownContacts, KnownServers
from networking.server import SuiteServer

FAST = Argon2Params(time_cost=1, memory_cost=8 * 1024, parallelism=1)


def texts(widget) -> str:
    """All label texts inside a widget."""
    own = [str(widget.cget("text"))] if hasattr(widget, "_text") else []
    return "\n".join(own + [texts(c) for c in widget.winfo_children()])


class TestApp(unittest.TestCase):
    def setUp(self):
        self.root = get_root()
        polling = mock.patch.object(chat_window, "POLL_MS", 10**8)  # tests fetch when they need to
        polling.start()
        self.addCleanup(polling.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        key, _ = rsa_cipher.generate_key_pair(2048)
        auth = AuthManager(Database(self.dir / "srv.db"), rsa_bits=2048, kdf_params=FAST)
        self.server = SuiteServer(key, auth=auth, port=0).start()

    def tearDown(self):
        clear_root()
        self.server.shutdown()
        self.tmp.cleanup()

    def app(self, name) -> Shell:
        shell = Shell(self.root, AppContext(self.root, KnownServers(self.dir / f"{name}-servers.json"),
                                            KnownContacts(self.dir / f"{name}-contacts.json")))
        shell.login.confirm_server = lambda fp: fp == self.server.fingerprint
        shell.login.port_entry.delete(0, "end")
        shell.login.port_entry.insert(0, str(self.server.address[1]))
        return shell

    def wait(self, *shells):
        deadline = time.time() + 60
        while any(s.ctx.pending for s in shells) and time.time() < deadline:
            self.root.update()
            time.sleep(0.01)
        self.root.update()
        self.assertFalse(any(s.ctx.pending for s in shells))

    def enter(self, shell, name, password=None, sign_up=False):
        page = shell.login
        if page.signing_up != sign_up:
            page._switch()
        for entry, text in ((page.user_entry, name), (page.pass_entry, password or name + "-password"),
                            (page.repeat_entry, password or name + "-password")):
            entry.delete(0, "end")
            entry.insert(0, text)
        page.submit()
        self.wait(shell)

    def signed_up(self, name) -> Shell:
        shell = self.app(name)
        self.enter(shell, name, sign_up=True)
        self.assertIsNotNone(shell.main, shell.login.status.cget("text"))
        return shell

    def chat(self, shell):
        return shell.main.frames["Chats"]

    def open_with(self, shell, peer):
        page = self.chat(shell)
        page.new_entry.insert(0, peer)
        page.start_chat()
        self.wait(shell)
        return page

    def send(self, shell, text):
        self.chat(shell).msg_entry.insert(0, text)
        self.chat(shell).send_text()
        self.wait(shell)

    def fetch(self, shell):
        self.chat(shell).fetch_now()
        self.wait(shell)

    def test_nothing_opens_before_login(self):
        shell = self.app("alice")
        self.assertIsNone(shell.main)
        self.enter(shell, "alice", "wrong-password")
        self.assertIsNone(shell.main)
        self.assertIn("nvalid", shell.login.status.cget("text"))
        self.enter(shell, "alice", sign_up=True)
        self.assertEqual(list(shell.main.frames), [label for label, _ in PAGES])
        self.assertEqual(shell.login.pass_entry.get(), "")
        client = shell.ctx.client
        shell.ctx.disconnect()
        self.wait(shell)
        self.assertIsNone(shell.main)
        self.assertIsNone(client.private_key)
        self.enter(shell, "alice")  # the same account again, on a new connection
        self.assertIsNotNone(shell.main)

    def test_login_page_errors(self):
        shell = self.app("alice")
        shell.login._switch()
        shell.login.user_entry.insert(0, "alice")
        shell.login.pass_entry.insert(0, "one-password")
        shell.login.repeat_entry.insert(0, "other-password")
        shell.login.submit()
        self.assertIn("do not match", shell.login.status.cget("text"))
        shell.login.confirm_server = lambda fp: False
        self.enter(shell, "alice", sign_up=True)
        self.assertIn("not trusted", shell.login.status.cget("text"))
        self.assertIsNone(shell.ctx.client)

    def test_server_not_running(self):
        shell = self.app("alice")
        shell.login.port_entry.delete(0, "end")
        shell.login.port_entry.insert(0, "1")
        self.enter(shell, "alice")
        self.assertIn("python -m networking.server", shell.login.status.cget("text"))

    def test_conversation(self):
        alice, bob = self.signed_up("alice"), self.signed_up("bob")
        self.open_with(alice, "bob")
        self.send(alice, "Hello Bob")
        self.assertEqual(self.chat(alice).msg_entry.get(), "")
        self.fetch(bob)
        page = self.chat(bob)
        self.assertIn("Hello Bob", texts(page.rows))
        self.assertEqual(page.unread, {alice.ctx.client.user_id: 1})
        self.fetch(alice)
        (sent,) = self.chat(alice).messages[bob.ctx.client.user_id]
        self.assertEqual(sent.state, "delivered")

        page.open_chat(alice.ctx.client.user_id)
        self.wait(bob)
        self.assertEqual(page.unread, {})
        self.assertIn("Hello Bob", texts(page.bubble_box))
        self.fetch(alice)
        self.assertEqual(sent.state, "read")
        self.assertIn("read", texts(self.chat(alice).bubble_box))

        path = self.dir / "notes.txt"
        path.write_bytes(b"file content")
        page.send_file(str(path))
        self.wait(bob)
        self.fetch(alice)
        received = self.chat(alice).messages[bob.ctx.client.user_id][-1]
        self.assertEqual((received.file_name, received.file_data), ("notes.txt", b"file content"))

        # Alice keeps the file encrypted on her disk; only her account can open it.
        saved, opened = self.dir / "notes.txt.scs", self.dir / "opened.txt"
        self.chat(alice).save_encrypted(received, str(saved))
        self.wait(alice)
        self.assertNotIn(b"file content", saved.read_bytes())
        page.open_encrypted(str(saved), str(opened))
        self.wait(bob)
        self.assertIn("another account", page.status.cget("text"))
        self.assertFalse(opened.exists())
        alice.ctx.disconnect()
        self.wait(alice)
        self.enter(alice, "alice")
        self.chat(alice).open_encrypted(str(saved), str(opened))
        self.wait(alice)
        self.assertEqual(opened.read_bytes(), b"file content")

        page.close_chat()
        self.assertIn("You: File: notes.txt", texts(page.rows))
        bob.ctx.disconnect()
        self.wait(bob)
        self.enter(bob, "bob")
        self.assertEqual([m.kind for m in self.chat(bob).messages[alice.ctx.client.user_id]], ["text", "file"])

    def test_keys(self):
        alice, bob = self.signed_up("alice"), self.signed_up("bob")
        page = self.open_with(alice, "bob")
        self.send(alice, "one")
        first = page.messages[page.open_peer][0].key_id
        page._toggle_security()
        self.wait(alice)
        self.assertIn(first[:16], texts(page.security))
        page.rotate_key(first)
        self.wait(alice)
        self.send(alice, "two")
        second = page.messages[page.open_peer][1].key_id
        self.assertNotEqual(first, second)

        keys = alice.main.frames["Session keys"]
        alice.main.show("Session keys")
        self.wait(alice)
        self.assertEqual({k["status"] for k in keys._keys.values()}, {"active", "rotated"})
        keys.refresh(select=second)
        self.wait(alice)
        keys._revoke()
        self.assertIn("reason", keys.status.cget("text"))
        keys.reason_entry.insert(0, "device lost")
        keys._revoke()
        self.wait(alice)
        self.assertIn("device lost", keys.details.get("1.0", "end"))
        self.send(alice, "three")  # the chat replaces the revoked key by itself
        self.assertNotIn(page.messages[page.open_peer][2].key_id, (first, second))
        self.fetch(bob)
        chat = self.chat(bob).messages[alice.ctx.client.user_id]
        self.assertEqual([m.kind for m in chat], ["text", "error", "text"])

    def test_unknown_user_and_self(self):
        alice = self.signed_up("alice")
        page = self.open_with(alice, "nobody")
        self.assertIsNone(page.open_peer)
        self.assertIn("No such user", page.status.cget("text"))
        page.new_entry.delete(0, "end")
        self.open_with(alice, "Alice")
        self.assertIn("yourself", page.status.cget("text"))

    def test_lost_connection_returns_to_login(self):
        alice = self.signed_up("alice")
        alice.ctx.client.conn.channel.sock.close()
        self.fetch(alice)
        self.assertIsNone(alice.main)
        self.assertIn("log in again", alice.login.status.cget("text"))


if __name__ == "__main__":
    unittest.main()
