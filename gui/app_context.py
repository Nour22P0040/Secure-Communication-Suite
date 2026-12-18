"""State shared by the pages: the server connection, the logged-in user and background jobs."""

from __future__ import annotations

import queue
import threading
from typing import Callable, Optional

from authentication import NotAuthenticatedError
from networking.client import KnownContacts, KnownServers, SecureClient, SuiteClient
from networking.secure_channel import ChannelError

POLL_MS = 50


class AppContext:
    """One account and one connection for the whole application.

    Network and crypto work runs in a background thread. Results are delivered on the GUI thread.
    """

    def __init__(self, widget, known_servers: Optional[KnownServers] = None,
                 contacts: Optional[KnownContacts] = None) -> None:
        self.widget = widget
        self.known_servers = known_servers or KnownServers()
        self.contacts = contacts or KnownContacts(KnownContacts.DEFAULT_PATH)
        self.client: Optional[SuiteClient] = None
        self.address: Optional[tuple[str, int]] = None
        self.pending = 0
        self.on_logged_out: Callable[[str], None] = lambda _reason: None
        self._jobs: "queue.Queue" = queue.Queue()
        self._results: "queue.Queue" = queue.Queue()
        self._closed = False
        threading.Thread(target=self._work, name="app-worker", daemon=True).start()
        self._after = widget.after(POLL_MS, self._drain)

    @property
    def logged_in(self) -> bool:
        return self.client is not None and self.client.logged_in

    def submit(self, job: Callable, on_done: Callable = lambda _result: None,
               on_error: Callable[[Exception], None] = lambda _exc: None) -> None:
        """Run ``job`` in the background, then ``on_done(result)`` or ``on_error(exc)`` on the GUI thread."""
        self.pending += 1
        self._jobs.put((self.client, job, on_done, on_error))

    def _work(self) -> None:
        while (item := self._jobs.get()) is not None:
            client, job, on_done, on_error = item
            try:
                self._results.put((client, on_done, job(), None))
            except Exception as exc:  # noqa: BLE001 - shown to the user by on_error
                self._results.put((client, on_error, exc, exc))

    def _drain(self) -> None:
        while not self._closed:
            try:
                client, callback, value, error = self._results.get_nowait()
            except queue.Empty:
                break
            self.pending -= 1
            if client is not self.client:
                continue  # belongs to a connection that was closed in the meantime
            if self.logged_in and isinstance(error, (ChannelError, NotAuthenticatedError)):
                self.disconnect(f"Connection to the server ended: {error}. Please log in again.")
            else:
                callback(value)
        if not self._closed:
            self._after = self.widget.after(POLL_MS, self._drain)

    def connect(self, host: str, port: int, fingerprint: Optional[str], confirm: Callable[[str], bool],
                on_done: Callable[[], None], on_error: Callable[[Exception], None]) -> None:
        """Open the secure channel. ``confirm`` is asked about the key of a server seen for the first time."""
        pinned = fingerprint or self.known_servers.get(host, port)

        def done(conn: SecureClient) -> None:
            if pinned is None and not confirm(conn.server_fingerprint):
                self._jobs.put((self.client, conn.close, lambda _r: None, lambda _e: None))
                self.pending += 1
                return on_error(ValueError("Server not trusted: disconnected."))
            self.known_servers.pin(host, port, conn.server_fingerprint)
            self.client, self.address = SuiteClient(conn, self.contacts), (host, port)
            on_done()

        self.submit(lambda: SecureClient(host, port, pinned, allow_unpinned=pinned is None), done, on_error)

    def disconnect(self, reason: str = "") -> None:
        """Log out: close the connection and forget all keys."""
        client, self.client, self.address = self.client, None, None
        if client is not None:
            self.submit(client.close)
        self.on_logged_out(reason)

    def close(self) -> None:
        """Stop the background work (the window is closing)."""
        self._closed = True
        self.widget.after_cancel(self._after)
        client, self.client = self.client, None
        if client is not None:
            self._jobs.put((None, client.close, lambda _r: None, lambda _e: None))
        self._jobs.put(None)
