"""CustomTkinter page for the integrated client: connect, log in, manage session keys, chat and send files."""

from __future__ import annotations

import queue
import threading
from datetime import datetime, timedelta
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Callable, Optional

import customtkinter as ctk

from gui_common import ERR_COLOR, INFO_COLOR, MONO, OK_COLOR, SECONDARY_BTN, bold_label, set_entry
from networking.client import DEFAULT_PORT, ChatMessage, KnownServers, SecureClient, SuiteClient

LIFETIMES = {"1 hour": timedelta(hours=1), "24 hours": timedelta(hours=24), "7 days": timedelta(days=7)}
POLL_MS = 2000
NO_KEYS = "(no sessions)"


class ChatFrame(ctk.CTkFrame):
    def __init__(self, master, known_servers: Optional[KnownServers] = None, **kwargs) -> None:
        super().__init__(master, fg_color="transparent", **kwargs)
        self.known = known_servers or KnownServers()
        self.client: Optional[SuiteClient] = None
        self.mono = ctk.CTkFont(family=MONO, size=12)
        self._jobs: "queue.Queue" = queue.Queue()
        self._results: "queue.Queue" = queue.Queue()
        self.pending = 0
        self._fetching = False
        self._keys: dict[str, dict] = {}
        self._files: dict[str, bytes] = {}
        threading.Thread(target=self._worker, name="chat-worker", daemon=True).start()

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)
        ctk.CTkLabel(self, text="Secure Chat", font=ctk.CTkFont(size=22, weight="bold")).grid(
            row=0, column=0, sticky="w", padx=4, pady=(0, 8))
        self._build_connection().grid(row=1, column=0, sticky="ew", pady=(0, 8))
        self._build_account().grid(row=2, column=0, sticky="ew", pady=(0, 8))
        self._build_main().grid(row=3, column=0, sticky="nsew")
        self.status = ctk.CTkLabel(self, text="Connect to a server to begin.", text_color=INFO_COLOR,
                                   anchor="w", wraplength=820, justify="left")
        self.status.grid(row=4, column=0, sticky="ew", padx=4, pady=(8, 0))
        self._refresh_state()
        self.after(100, self._drain)
        self.after(POLL_MS, self._poll_messages)

    def _build_connection(self) -> ctk.CTkFrame:
        bar = ctk.CTkFrame(self)
        bar.grid_columnconfigure(5, weight=1)
        ctk.CTkLabel(bar, text="Server").grid(row=0, column=0, padx=(14, 6), pady=10)
        self.host_entry = ctk.CTkEntry(bar, width=130)
        self.host_entry.insert(0, "127.0.0.1")
        self.host_entry.grid(row=0, column=1, pady=10)
        self.port_entry = ctk.CTkEntry(bar, width=70)
        self.port_entry.insert(0, str(DEFAULT_PORT))
        self.port_entry.grid(row=0, column=2, padx=6, pady=10)
        ctk.CTkLabel(bar, text="Fingerprint").grid(row=0, column=3, padx=(8, 6), pady=10)
        self.fp_entry = ctk.CTkEntry(bar, font=self.mono, placeholder_text="pinned server key (empty: ask on connect)")
        self.fp_entry.grid(row=0, column=4, columnspan=2, sticky="ew", pady=10)
        self.connect_btn = ctk.CTkButton(bar, text="Connect", width=90, command=self._connect)
        self.connect_btn.grid(row=0, column=6, padx=(8, 4), pady=10)
        self.disconnect_btn = ctk.CTkButton(bar, text="Disconnect", width=90, command=self._disconnect,
                                            **SECONDARY_BTN)
        self.disconnect_btn.grid(row=0, column=7, padx=(4, 14), pady=10)
        self._load_pinned()
        return bar

    def _build_account(self) -> ctk.CTkFrame:
        bar = ctk.CTkFrame(self)
        bar.grid_columnconfigure(5, weight=1)
        ctk.CTkLabel(bar, text="Username").grid(row=0, column=0, padx=(14, 6), pady=10)
        self.user_entry = ctk.CTkEntry(bar, width=140)
        self.user_entry.grid(row=0, column=1, pady=10)
        ctk.CTkLabel(bar, text="Password").grid(row=0, column=2, padx=(10, 6), pady=10)
        self.pass_entry = ctk.CTkEntry(bar, width=160, show="•")
        self.pass_entry.grid(row=0, column=3, pady=10)
        self.pass_entry.bind("<Return>", lambda _e: self._login())
        self.account_label = ctk.CTkLabel(bar, text="", anchor="w")
        self.account_label.grid(row=0, column=5, sticky="ew", padx=10)
        self.register_btn = ctk.CTkButton(bar, text="Register", width=90, command=self._do_register, **SECONDARY_BTN)
        self.register_btn.grid(row=0, column=6, padx=4, pady=10)
        self.login_btn = ctk.CTkButton(bar, text="Log in", width=80, command=self._login)
        self.login_btn.grid(row=0, column=7, padx=4, pady=10)
        self.logout_btn = ctk.CTkButton(bar, text="Log out", width=80, command=self._logout, **SECONDARY_BTN)
        self.logout_btn.grid(row=0, column=8, padx=(4, 14), pady=10)
        return bar

    def _build_main(self) -> ctk.CTkFrame:
        main = ctk.CTkFrame(self, fg_color="transparent")
        main.grid_columnconfigure(1, weight=1)
        main.grid_rowconfigure(0, weight=1)

        side = ctk.CTkFrame(main, width=300)
        side.grid(row=0, column=0, sticky="nsw", padx=(0, 8))
        side.grid_columnconfigure(0, weight=1)
        bold_label(side, "New session").grid(row=0, column=0, columnspan=2, sticky="w", padx=12, pady=(10, 4))
        self.recipient_entry = ctk.CTkEntry(side, placeholder_text="recipient username")
        self.recipient_entry.grid(row=1, column=0, columnspan=2, sticky="ew", padx=12, pady=3)
        self.peer_fp_entry = ctk.CTkEntry(side, placeholder_text="recipient fingerprint (optional)")
        self.peer_fp_entry.grid(row=2, column=0, columnspan=2, sticky="ew", padx=12, pady=3)
        self.lifetime_menu = ctk.CTkOptionMenu(side, values=list(LIFETIMES), width=110)
        self.lifetime_menu.set("1 hour")
        self.lifetime_menu.grid(row=3, column=0, sticky="w", padx=12, pady=3)
        self.start_btn = ctk.CTkButton(side, text="Start", width=80, command=self._start_session)
        self.start_btn.grid(row=3, column=1, sticky="e", padx=12, pady=3)

        bold_label(side, "Session key").grid(row=4, column=0, columnspan=2, sticky="w", padx=12, pady=(14, 4))
        self.key_menu = ctk.CTkOptionMenu(side, values=[NO_KEYS], width=270, command=lambda _v: self._show_key())
        self.key_menu.grid(row=5, column=0, columnspan=2, sticky="ew", padx=12, pady=3)
        self.key_info = ctk.CTkLabel(side, text="", font=self.mono, justify="left", anchor="w")
        self.key_info.grid(row=6, column=0, columnspan=2, sticky="ew", padx=12, pady=3)
        ctk.CTkButton(side, text="Refresh", width=80, command=self._refresh_keys, **SECONDARY_BTN).grid(
            row=7, column=0, sticky="w", padx=12, pady=3)
        ctk.CTkButton(side, text="Rotate", width=80, command=self._rotate).grid(
            row=7, column=1, sticky="e", padx=12, pady=3)
        self.reason_entry = ctk.CTkEntry(side, placeholder_text="revocation reason")
        self.reason_entry.grid(row=8, column=0, sticky="ew", padx=(12, 4), pady=3)
        ctk.CTkButton(side, text="Revoke", width=80, fg_color=ERR_COLOR, hover_color=("#8c1d17", "#d94f4f"),
                      command=self._revoke).grid(row=8, column=1, sticky="e", padx=12, pady=(3, 12))

        chat = ctk.CTkFrame(main)
        chat.grid(row=0, column=1, sticky="nsew")
        chat.grid_columnconfigure(0, weight=1)
        chat.grid_rowconfigure(0, weight=1)
        self.transcript = ctk.CTkTextbox(chat, wrap="word", state="disabled")
        self.transcript.grid(row=0, column=0, columnspan=3, sticky="nsew", padx=10, pady=(10, 6))
        self.msg_entry = ctk.CTkEntry(chat, placeholder_text="message (encrypted end to end)")
        self.msg_entry.grid(row=1, column=0, sticky="ew", padx=(10, 6), pady=4)
        self.msg_entry.bind("<Return>", lambda _e: self._send_text())
        ctk.CTkButton(chat, text="Send", width=80, command=self._send_text).grid(row=1, column=1, padx=4, pady=4)
        ctk.CTkButton(chat, text="Send file…", width=90, command=self._send_file_dialog, **SECONDARY_BTN).grid(
            row=1, column=2, padx=(4, 10), pady=4)
        self.files_menu = ctk.CTkOptionMenu(chat, values=["(no files received)"])
        self.files_menu.grid(row=2, column=0, sticky="ew", padx=(10, 6), pady=(4, 10))
        ctk.CTkButton(chat, text="Save file…", width=90, command=self._save_file_dialog, **SECONDARY_BTN).grid(
            row=2, column=2, padx=(4, 10), pady=(4, 10))
        return main

    def _worker(self) -> None:
        while True:
            fn, on_done, silent = self._jobs.get()
            try:
                self._results.put((on_done, fn(), None, silent))
            except Exception as exc:  # noqa: BLE001 - shown in the status line
                self._results.put((on_done, None, exc, silent))

    def _submit(self, fn: Callable, on_done: Callable = lambda _r: None, message: str = "",
                silent: bool = False) -> None:
        self.pending += 1
        if message:
            self._set_status(message, INFO_COLOR)
        self._jobs.put((fn, on_done, silent))

    def _drain(self) -> None:
        try:
            while True:
                on_done, result, error, silent = self._results.get_nowait()
                self.pending -= 1
                if error is None:
                    on_done(result)
                elif not silent:
                    self._set_status(f"✗ {error}", ERR_COLOR)
                self._refresh_state()
        except queue.Empty:
            pass
        if self.winfo_exists():
            self.after(50, self._drain)

    def _address(self) -> tuple[str, int]:
        return self.host_entry.get().strip(), int(self.port_entry.get().strip())

    def _load_pinned(self) -> None:
        try:
            pinned = self.known.get(*self._address())
        except ValueError:
            return
        if pinned:
            set_entry(self.fp_entry, pinned)

    def _connect(self, confirm: Callable[[str], bool] = None) -> None:
        try:
            host, port = self._address()
        except ValueError:
            return self._set_status("Port must be a number.", ERR_COLOR)
        pinned = self.fp_entry.get().strip() or None
        self._disconnect(quiet=True)

        def done(conn: SecureClient) -> None:
            if pinned is None:
                ask = confirm or (lambda fp: messagebox.askyesno(
                    "Trust this server?", f"First connection to {host}:{port}.\n\nServer key fingerprint:\n{fp}\n\n"
                    "Compare it with the fingerprint shown by the server. Trust it?"))
                if not ask(conn.server_fingerprint):
                    conn.close()
                    return self._set_status("Server not trusted: disconnected.", ERR_COLOR)
                self.known.pin(host, port, conn.server_fingerprint)
                set_entry(self.fp_entry, conn.server_fingerprint)
            self.client = SuiteClient(conn)
            self._set_status(f"✓ Secure channel to {host}:{port} established (server key verified).", OK_COLOR)

        self._submit(lambda: SecureClient(host, port, expected_fingerprint=pinned, allow_unpinned=pinned is None),
                     done, f"Connecting to {host}:{port}…")

    def _disconnect(self, quiet: bool = False) -> None:
        client, self.client = self.client, None
        self._keys.clear()
        if client is not None:
            self._submit(client.close, silent=True)
        if not quiet:
            self._set_status("Disconnected.", INFO_COLOR)
        self._refresh_state()

    def _credentials(self) -> Optional[tuple[SuiteClient, str, str]]:
        if self.client is None:
            self._set_status("Connect to a server first.", ERR_COLOR)
            return None
        return self.client, self.user_entry.get().strip(), self.pass_entry.get()

    def _do_register(self) -> None:
        creds = self._credentials()
        if creds:
            client, user, password = creds
            self._submit(lambda: client.register(user, password),
                         lambda fp: self._set_status(f"✓ Account '{user}' created. Your key fingerprint: "
                                                     f"{fp[:19]}…  You can log in now.", OK_COLOR),
                         "Generating your key pair and creating the account…")

    def _login(self) -> None:
        creds = self._credentials()
        if creds:
            client, user, password = creds

            def done(_r) -> None:
                self.pass_entry.delete(0, "end")
                self._set_status(f"✓ Logged in as {client.username}. Private key unlocked on this computer.",
                                 OK_COLOR)
                self._refresh_keys()

            self._submit(lambda: client.login(user, password), done, "Logging in…")

    def _logout(self) -> None:
        if self.client is not None and self.client.logged_in:
            self._keys.clear()
            self._submit(self.client.logout, lambda _r: self._set_status("Logged out.", INFO_COLOR))

    def _logged_in(self) -> Optional[SuiteClient]:
        if self.client is None or not self.client.logged_in:
            self._set_status("Log in first.", ERR_COLOR)
            return None
        return self.client

    def _key_label(self, k: dict) -> str:
        peer = k["recipient"] if k["owner_id"] == self.client.user_id else k["owner"]
        return f"{k['key_id'][:8]}  {peer}  [{k['status']}]"

    def _refresh_keys(self, select: Optional[str] = None) -> None:
        client = self._logged_in()
        if client is None:
            return

        def done(keys: list[dict]) -> None:
            self._keys = {self._key_label(k): k for k in keys}
            labels = list(self._keys) or [NO_KEYS]
            self.key_menu.configure(values=labels)
            chosen = next((l for l, k in self._keys.items() if k["key_id"] == select), None)
            if chosen is None and self.key_menu.get() not in labels:
                chosen = labels[0]
            if chosen:
                self.key_menu.set(chosen)
            self._show_key()

        self._submit(client.list_keys, done)

    def _selected_key(self) -> Optional[dict]:
        key = self._keys.get(self.key_menu.get())
        if key is None:
            self._set_status("Select or start a session first.", ERR_COLOR)
        return key

    def _show_key(self) -> None:
        k = self._keys.get(self.key_menu.get())
        if k is None:
            return self.key_info.configure(text="")
        expires = (k["expires_at"] or "")[:16].replace("T", " ")
        self.key_info.configure(text=f"{k['owner']} → {k['recipient']}\n{k['status']}, expires {expires} UTC",
                                text_color=OK_COLOR if k["status"] == "active" else ERR_COLOR)

    def _start_session(self) -> None:
        client = self._logged_in()
        recipient = self.recipient_entry.get().strip()
        if client is None:
            return
        if not recipient:
            return self._set_status("Enter the recipient's username.", ERR_COLOR)
        fp = self.peer_fp_entry.get().strip() or None
        lifetime = LIFETIMES[self.lifetime_menu.get()]

        def done(k: dict) -> None:
            self._set_status(f"✓ Session key {k['key_id'][:8]} with {recipient} created and wrapped for both of you.",
                             OK_COLOR)
            self._refresh_keys(select=k["key_id"])

        self._submit(lambda: client.create_session(recipient, lifetime, fp), done, f"Starting session with {recipient}…")

    def _rotate(self) -> None:
        client, key = self._logged_in(), self._selected_key()
        if client and key:
            self._submit(lambda: client.rotate_key(key["key_id"]),
                         lambda k: (self._set_status(f"✓ Rotated: new key {k['key_id'][:8]}.", OK_COLOR),
                                    self._refresh_keys(select=k["key_id"])))

    def _revoke(self) -> None:
        client, key = self._logged_in(), self._selected_key()
        reason = self.reason_entry.get().strip()
        if not (client and key):
            return
        if not reason:
            return self._set_status("Enter a reason for the revocation.", ERR_COLOR)
        self._submit(lambda: client.revoke_key(key["key_id"], reason),
                     lambda k: (self.reason_entry.delete(0, "end"),
                                self._set_status(f"✓ Key {k['key_id'][:8]} revoked.", OK_COLOR),
                                self._refresh_keys(select=k["key_id"])))

    def _append(self, line: str) -> None:
        self.transcript.configure(state="normal")
        self.transcript.insert("end", line + "\n")
        self.transcript.see("end")
        self.transcript.configure(state="disabled")

    def _send_text(self) -> None:
        client, key = self._logged_in(), self._selected_key()
        text = self.msg_entry.get()
        if not (client and key and text):
            return

        def done(_r) -> None:
            self.msg_entry.delete(0, "end")
            self._append(f"[{datetime.now():%H:%M}] me: {text}")

        self._submit(lambda: client.send_text(key["key_id"], text), done)

    def _send_file_dialog(self) -> None:
        if self._logged_in() and self._selected_key():
            path = filedialog.askopenfilename(title="Send file")
            if path:
                self.send_file(path)

    def send_file(self, path: str) -> None:
        client, key = self._logged_in(), self._selected_key()
        if client and key:
            name = Path(path).name
            self._submit(lambda: client.send_file(key["key_id"], path),
                         lambda _r: (self._append(f"[{datetime.now():%H:%M}] me: sent file {name}"),
                                     self._set_status(f"✓ {name} sent encrypted.", OK_COLOR)),
                         f"Encrypting and sending {name}…")

    def _save_file_dialog(self) -> None:
        name = self.files_menu.get()
        if name not in self._files:
            return self._set_status("No received file selected.", ERR_COLOR)
        path = filedialog.asksaveasfilename(title="Save received file", initialfile=name.split("  ", 1)[-1])
        if path:
            Path(path).write_bytes(self._files[name])
            self._set_status(f"Saved to {path}", OK_COLOR)

    def _poll_messages(self) -> None:
        if self.client is not None and self.client.logged_in and not self._fetching:
            self.fetch_now()
        if self.winfo_exists():
            self.after(POLL_MS, self._poll_messages)

    def fetch_now(self) -> None:
        client = self.client
        if client is None or not client.logged_in:
            return
        self._fetching = True

        def done(messages: list[ChatMessage]) -> None:
            self._fetching = False
            for m in messages:
                when = f"{m.created_at:%H:%M}" if m.created_at else "--:--"
                if m.kind == "text":
                    self._append(f"[{when}] {m.sender}: {m.text}")
                elif m.kind == "file":
                    label = f"{m.sender}  {m.file_name}"
                    self._files[label] = m.file_data
                    self.files_menu.configure(values=list(self._files))
                    self.files_menu.set(label)
                    self._append(f"[{when}] {m.sender}: sent file {m.file_name} ({len(m.file_data)} bytes)")
                else:
                    self._append(f"[{when}] ⚠ from {m.sender}: {m.text}")

        def fetch():
            try:
                return client.fetch_messages()
            finally:
                self._fetching = False

        self._submit(fetch, done, silent=True)

    def _refresh_state(self) -> None:
        connected = self.client is not None
        logged_in = connected and self.client.logged_in
        self.disconnect_btn.configure(state="normal" if connected else "disabled")
        for btn in (self.register_btn, self.login_btn):
            btn.configure(state="normal" if connected and not logged_in else "disabled")
        self.logout_btn.configure(state="normal" if logged_in else "disabled")
        self.start_btn.configure(state="normal" if logged_in else "disabled")
        if logged_in:
            self.account_label.configure(text=f"Logged in as {self.client.username}", text_color=OK_COLOR)
        elif connected:
            self.account_label.configure(text="Connected, not logged in", text_color=INFO_COLOR)
        else:
            self.account_label.configure(text="Not connected", text_color=INFO_COLOR)

    def _set_status(self, text: str, color=INFO_COLOR) -> None:
        self.status.configure(text=text, text_color=color)

    def destroy(self) -> None:
        if self.client is not None:
            try:
                self.client.close()
            except Exception:  # noqa: BLE001
                pass
        super().destroy()
