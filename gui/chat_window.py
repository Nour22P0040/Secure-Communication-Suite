"""Chats page: the list of conversations and the open conversation.

Each message is hashed (SHA-256), signed (RSA-PSS) and encrypted (AES-256-GCM) by networking.client with a
session key that the key-management module created and wrapped with RSA-OAEP.
"""

from __future__ import annotations

import tkinter as tk
from datetime import datetime, timezone
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Optional

import customtkinter as ctk

from gui.app_context import AppContext
from gui.gui_common import (
    ACCENT, ACCENT_HOVER, BG, DANGER_BTN, ERR_COLOR, INFO_COLOR, LINE, LINK, MONO, MUTED, OK_COLOR,
    SECONDARY_BTN, SURFACE, SURFACE_HOVER, TEXT, avatar, bold_label, circle, fmt_size, on_click, short_time,
)
from crypto_modules.aes_cipher import DecryptionError
from crypto_modules.file_encryption import NotEncryptedFileError
from key_management import KMSError
from networking.client import ChatMessage

POLL_MS = 500  # how often new messages are fetched
SHOWN_MESSAGES = 50  # drawn when a conversation opens; older ones on request
MAX_RECEIPTS = 100
TICKS = {"sent": "✓", "delivered": "✓✓", "read": "✓✓ read"}
ENCRYPTED_SUFFIX = ".scs"
ENCRYPTED_TYPES = [("Encrypted files", "*.scs"), ("All files", "*.*")]
_OLDEST = datetime.min.replace(tzinfo=timezone.utc)


def preview(m: ChatMessage) -> str:
    text = f"File: {m.file_name}" if m.kind == "file" else m.text
    text = " ".join(("You: " + text if m.outgoing else text).split())
    return text if len(text) <= 70 else text[:69] + "…"


class ChatFrame(ctk.CTkFrame):
    def __init__(self, master, context: AppContext, **kwargs) -> None:
        super().__init__(master, fg_color=BG, corner_radius=0, **kwargs)
        self.ctx = context
        self.client = context.client
        self.messages: dict[str, list[ChatMessage]] = {}  # user ID -> conversation
        self.names: dict[str, str] = {}
        self.unread: dict[str, int] = {}
        self.open_peer: Optional[str] = None
        self._bubbles: dict[str, ctk.CTkLabel] = {}  # message ID -> time/tick label
        self._fetching = True  # until the history is loaded

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.list_view = self._build_list()
        self.chat_view = self._build_chat()
        self.list_view.grid(row=0, column=0, sticky="nsew")
        self.status = ctk.CTkLabel(self, text="Loading your messages…", text_color=INFO_COLOR, anchor="w",
                                   wraplength=820, justify="left")
        self.status.grid(row=1, column=0, sticky="ew", pady=(6, 0))
        context.submit(self.client.load_history, self._history_loaded, self._fetch_failed)
        self._after = self.after(POLL_MS, self._poll)

    # --- list of conversations -------------------------------------------------

    def _build_list(self) -> ctk.CTkFrame:
        view = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        view.grid_columnconfigure(0, weight=1)
        view.grid_rowconfigure(1, weight=1)
        ctk.CTkLabel(view, text="Chats", font=ctk.CTkFont(size=24, weight="bold")).grid(row=0, column=0, sticky="w")
        self.new_entry = ctk.CTkEntry(view, placeholder_text="Username to chat with", width=200, height=34)
        self.new_entry.grid(row=0, column=1, padx=8)
        self.new_entry.bind("<Return>", lambda _e: self.start_chat())
        ctk.CTkButton(view, text="+ New chat", width=100, height=34, command=self.start_chat).grid(row=0, column=2)
        ctk.CTkButton(view, text="Open encrypted file…", width=150, height=34, command=self._choose_encrypted,
                      **SECONDARY_BTN).grid(row=0, column=3, padx=(8, 0))
        self.rows = ctk.CTkScrollableFrame(view, fg_color=BG, corner_radius=0)
        self.rows.grid(row=1, column=0, columnspan=4, sticky="nsew", pady=(12, 0))
        self.rows.grid_columnconfigure(0, weight=1)
        return view

    def _draw_list(self) -> None:
        for child in self.rows.winfo_children():
            child.destroy()
        order = sorted(self.messages, key=lambda p: self.messages[p][-1].created_at or _OLDEST, reverse=True)
        if not order:
            ctk.CTkLabel(self.rows, text="No conversations yet.\nType a username above to start one.",
                         text_color=MUTED).grid(row=0, column=0, pady=80)
        for i, peer_id in enumerate(order):
            self._draw_row(peer_id).grid(row=2 * i, column=0, sticky="ew")
            tk.Frame(self.rows, height=1, bg=LINE).grid(
                row=2 * i + 1, column=0, sticky="ew", padx=(66, 0))

    def _draw_row(self, peer_id: str) -> ctk.CTkFrame:
        name, last, unread = self.names[peer_id], self.messages[peer_id][-1], self.unread.get(peer_id, 0)
        row = ctk.CTkFrame(self.rows, fg_color=BG, corner_radius=0)
        row.grid_columnconfigure(1, weight=1)
        avatar(row, name).grid(row=0, column=0, rowspan=2, padx=(6, 14), pady=12)
        ctk.CTkLabel(row, text=name, anchor="w", font=ctk.CTkFont(size=15, weight="bold")).grid(
            row=0, column=1, sticky="sew", pady=(10, 0))
        ctk.CTkLabel(row, text=preview(last), anchor="w", text_color=ERR_COLOR if last.kind == "error" else MUTED).grid(
            row=1, column=1, sticky="new", pady=(0, 10))
        ctk.CTkLabel(row, text=short_time(last.created_at), text_color=LINK if unread else MUTED,
                     font=ctk.CTkFont(size=12)).grid(row=0, column=2, padx=10, sticky="se")
        if unread:
            circle(row, str(min(unread, 99)), 22, ACCENT, 12).grid(row=1, column=2, padx=10, sticky="ne")
        on_click(row, lambda: self.open_chat(peer_id))
        row.bind("<Enter>", lambda _e: row.configure(fg_color=SURFACE_HOVER))
        row.bind("<Leave>", lambda _e: row.configure(fg_color=BG))
        return row

    def start_chat(self) -> None:
        name = self.new_entry.get().strip()
        if not name:
            return self._set_status("Type the username of the person first.", ERR_COLOR)
        if name.lower() == self.client.username.lower():
            return self._set_status("You cannot chat with yourself.", ERR_COLOR)

        def done(result) -> None:
            info = result[0]
            self.new_entry.delete(0, "end")
            self.names[info["user_id"]] = info["username"]
            self.open_chat(info["user_id"])

        self.ctx.submit(lambda: self.client.lookup_user(username=name), done, self._fail)

    # --- open conversation -----------------------------------------------------

    def _build_chat(self) -> ctk.CTkFrame:
        view = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        view.grid_columnconfigure(0, weight=1)
        view.grid_rowconfigure(1, weight=1)
        self.header = ctk.CTkFrame(view)
        self.header.grid(row=0, column=0, columnspan=2, sticky="ew")

        self.bubble_box = ctk.CTkScrollableFrame(view, fg_color=BG, corner_radius=0)
        self.bubble_box.grid(row=1, column=0, sticky="nsew", pady=6)
        self.bubble_box.grid_columnconfigure(0, weight=1)
        self.security = ctk.CTkFrame(view, width=270)

        bar = ctk.CTkFrame(view, fg_color="transparent")
        bar.grid(row=2, column=0, columnspan=2, sticky="ew")
        bar.grid_columnconfigure(1, weight=1)
        circle(bar, "+", 44, SURFACE, 20, self._choose_file, SURFACE_HOVER).grid(row=0, column=0, padx=(0, 8))
        self.msg_entry = ctk.CTkEntry(bar, placeholder_text="Type a message", height=44, corner_radius=22,
                                      fg_color=SURFACE, border_width=0, font=ctk.CTkFont(size=14))
        self.msg_entry.grid(row=0, column=1, sticky="ew")
        self.msg_entry.bind("<Return>", lambda _e: self.send_text())
        circle(bar, "➤", 44, ACCENT, 18, self.send_text, ACCENT_HOVER).grid(row=0, column=2, padx=(8, 0))
        return view

    def open_chat(self, peer_id: str) -> None:
        self.open_peer = peer_id
        name = self.names[peer_id]
        for child in self.header.winfo_children():
            child.destroy()
        ctk.CTkButton(self.header, text="←", width=36, fg_color="transparent", hover_color=SURFACE_HOVER,
                      font=ctk.CTkFont(size=20), command=self.close_chat).pack(side="left", padx=(8, 4), pady=8)
        avatar(self.header, name, 38).pack(side="left", padx=4)
        ctk.CTkLabel(self.header, text=name, font=ctk.CTkFont(size=17, weight="bold")).pack(side="left", padx=8)
        ctk.CTkButton(self.header, text="Security", width=80, command=self._toggle_security, **SECONDARY_BTN).pack(
            side="right", padx=10)
        self.security.grid_forget()
        self._set_status("")
        self.list_view.grid_forget()
        self.chat_view.grid(row=0, column=0, sticky="nsew")
        self._draw_bubbles(SHOWN_MESSAGES)
        self.msg_entry.delete(0, "end")
        self.msg_entry.focus()
        self._mark_read(peer_id)

    def close_chat(self) -> None:
        self.open_peer = None
        self._bubbles.clear()
        self.chat_view.grid_forget()
        self.list_view.grid(row=0, column=0, sticky="nsew")
        self._set_status("")
        self._draw_list()

    def _draw_bubbles(self, limit: Optional[int]) -> None:
        for child in self.bubble_box.winfo_children():
            child.destroy()
        self._bubbles.clear()
        messages = self.messages.get(self.open_peer, [])
        shown = messages if limit is None else messages[-limit:]
        if len(shown) < len(messages):
            ctk.CTkButton(self.bubble_box, text="Show earlier messages", fg_color="transparent", text_color=LINK,
                          hover_color=SURFACE, command=lambda: self._draw_bubbles(None)).grid(pady=4)
        ctk.CTkLabel(self.bubble_box, text="Messages are end-to-end encrypted. Click a message to see how it is "
                                           "protected.", text_color=MUTED, font=ctk.CTkFont(size=12)).grid(pady=(4, 10))
        for m in shown:
            self._draw_bubble(m)
        self._scroll_down()

    def _draw_bubble(self, m: ChatMessage) -> None:
        small = ctk.CTkFont(size=11)
        bubble = ctk.CTkFrame(self.bubble_box, fg_color=ACCENT if m.outgoing else SURFACE, corner_radius=14)
        bubble.grid(sticky="e" if m.outgoing else "w", padx=8, pady=4)
        if m.kind == "file":
            ctk.CTkLabel(bubble, text=m.file_name, font=ctk.CTkFont(size=14, weight="bold"), wraplength=360,
                         justify="left").pack(anchor="w", padx=14, pady=(10, 0))
            ctk.CTkLabel(bubble, text=f"File, {fmt_size(len(m.file_data))}", font=small).pack(anchor="w", padx=14)
            buttons = ctk.CTkFrame(bubble, fg_color="transparent")
            buttons.pack(anchor="w", padx=14, pady=4)
            ctk.CTkButton(buttons, text="Save…", width=70, height=26, command=lambda: self._save_file(m),
                          **SECONDARY_BTN).pack(side="left")
            ctk.CTkButton(buttons, text="Save encrypted…", width=120, height=26,
                          command=lambda: self._choose_save_encrypted(m), **SECONDARY_BTN).pack(side="left", padx=(6, 0))
        else:
            ctk.CTkLabel(bubble, text=m.text, font=ctk.CTkFont(size=14), wraplength=440, justify="left",
                         text_color=ERR_COLOR if m.kind == "error" else TEXT).pack(anchor="w", padx=14, pady=(10, 0))
        meta = ctk.CTkLabel(bubble, text=self._meta(m), font=small, height=16,
                            text_color="#c3d4ff" if m.outgoing else MUTED)
        meta.pack(anchor="e", padx=14, pady=(0, 8))
        self._bubbles[m.message_id] = meta
        details = ctk.CTkLabel(bubble, text=self._details(m), justify="left", font=ctk.CTkFont(family=MONO, size=11),
                               text_color="#dbe5ff" if m.outgoing else MUTED)

        def toggle() -> None:
            if details.winfo_manager():
                details.pack_forget()
            else:
                details.pack(anchor="w", padx=14, pady=(0, 10))

        on_click(bubble, toggle)

    @staticmethod
    def _meta(m: ChatMessage) -> str:
        return short_time(m.created_at) + (f"  {TICKS[m.state]}" if m.outgoing else "")

    @staticmethod
    def _details(m: ChatMessage) -> str:
        if m.kind == "error":
            return f"Not shown because it could not be verified.\nKey ID     {m.key_id[:16]}"
        done = "created" if m.outgoing else "verified"
        return (f"Encrypted  AES-256-GCM, key {m.key_id[:8]}\n"
                f"Signature  RSA-PSS by {m.sender}, {done}\n"
                f"SHA-256    {done}\n  {m.sha256[:32]}\n  {m.sha256[32:]}")

    def _scroll_down(self) -> None:
        self.update_idletasks()
        self.bubble_box._parent_canvas.yview_moveto(1.0)

    # --- sending ---------------------------------------------------------------

    def send_text(self) -> None:
        peer_id, text = self.open_peer, self.msg_entry.get()
        if peer_id is None or not text.strip():
            return
        self.msg_entry.delete(0, "end")

        def failed(exc: Exception) -> None:
            self._fail(exc)
            if self.open_peer == peer_id and not self.msg_entry.get():
                self.msg_entry.insert(0, text)  # nothing is lost

        self.ctx.submit(lambda: self.client.send_text_to(peer_id, text), self._sent, failed)

    def _choose_file(self) -> None:
        path = filedialog.askopenfilename(title="Send file")
        if path:
            self.send_file(path)

    def send_file(self, path: str) -> None:
        peer_id = self.open_peer
        self._set_status(f"Encrypting and sending {Path(path).name}…")
        self.ctx.submit(lambda: self.client.send_file_to(peer_id, path), self._sent, self._fail)

    def _sent(self, message: ChatMessage) -> None:
        self._set_status("")
        self._add([message])

    def _save_file(self, m: ChatMessage) -> None:
        path = filedialog.asksaveasfilename(title="Save file", initialfile=m.file_name)
        if path:
            try:
                Path(path).write_bytes(m.file_data)
            except OSError as exc:
                return self._fail(exc)
            self._set_status(f"Saved to {path}", OK_COLOR)

    def _choose_save_encrypted(self, m: ChatMessage) -> None:
        path = filedialog.asksaveasfilename(title="Save encrypted", initialfile=m.file_name + ENCRYPTED_SUFFIX,
                                            filetypes=ENCRYPTED_TYPES)
        if path:
            self.save_encrypted(m, path)

    def save_encrypted(self, m: ChatMessage, path: str) -> None:
        self.ctx.submit(lambda: self.client.save_encrypted(m.file_data, path),
                        lambda _r: self._set_status(f"Saved encrypted to {path}. Only your account can open it.", OK_COLOR),
                        self._fail)

    def _choose_encrypted(self) -> None:
        path = filedialog.askopenfilename(title="Open encrypted file", filetypes=ENCRYPTED_TYPES)
        if path:
            output = filedialog.asksaveasfilename(title="Save the decrypted file as",
                                                  initialfile=Path(path).name.removesuffix(ENCRYPTED_SUFFIX))
            if output:
                self.open_encrypted(path, output)

    def open_encrypted(self, path: str, output: str) -> None:
        def failed(exc: Exception) -> None:
            if isinstance(exc, DecryptionError) and not isinstance(exc, NotEncryptedFileError):
                exc = ValueError("This file was changed, or it was saved by another account.")
            self._fail(exc)

        self.ctx.submit(lambda: self.client.open_encrypted(path, output),
                        lambda _r: self._set_status(f"Decrypted to {output}", OK_COLOR), failed)

    # --- receiving -------------------------------------------------------------

    def _history_loaded(self, messages: list[ChatMessage]) -> None:
        self._set_status("")
        self._add(messages)
        for m in messages:
            if not m.outgoing and m.state != "read" and m.peer_id != self.open_peer:
                self.unread[m.peer_id] = self.unread.get(m.peer_id, 0) + 1
        self._draw_list()
        self._fetching = False
        self.fetch_now()

    def _add(self, messages: list[ChatMessage]) -> None:
        for m in messages:
            self.messages.setdefault(m.peer_id, []).append(m)
            self.names.setdefault(m.peer_id, m.peer)
            if m.peer_id == self.open_peer:
                self._draw_bubble(m)
        if any(m.peer_id == self.open_peer for m in messages):
            self._scroll_down()

    def _poll(self) -> None:
        self._after = self.after(POLL_MS, self._poll)
        self.fetch_now()

    def fetch_now(self) -> None:
        """Get new messages, and the delivery state of sent ones."""
        if self._fetching:
            return
        self._fetching = True
        waiting = {m.message_id: m for chat in self.messages.values() for m in chat
                   if m.outgoing and m.kind != "error" and m.state != "read"}
        ids = list(waiting)[-MAX_RECEIPTS:]

        def job():
            return self.client.fetch_messages(), self.client.receipts(ids) if ids else {}

        def done(result) -> None:
            self._fetching = False
            new, receipts = result
            for message_id, state in receipts.items():
                message = waiting.get(message_id)
                if message is not None and message.state != state:
                    message.state = state
                    if message_id in self._bubbles:
                        self._bubbles[message_id].configure(text=self._meta(message))
            if new:
                self._add(new)
                for m in new:
                    if m.peer_id != self.open_peer:
                        self.unread[m.peer_id] = self.unread.get(m.peer_id, 0) + 1
                if any(m.peer_id == self.open_peer for m in new):
                    self._mark_read(self.open_peer)
                if self.open_peer is None:
                    self._draw_list()

        self.ctx.submit(job, done, self._fetch_failed)

    def _fetch_failed(self, exc: Exception) -> None:
        self._fetching = False
        self._fail(exc)

    def _mark_read(self, peer_id: str) -> None:
        self.unread.pop(peer_id, None)
        self.ctx.submit(lambda: self.client.mark_read(peer_id))

    # --- security panel --------------------------------------------------------

    def _toggle_security(self) -> None:
        if self.security.winfo_manager():
            self.security.grid_forget()
        else:
            self.security.grid(row=1, column=1, sticky="ns", padx=(8, 0), pady=6)
            self._load_security()

    def _load_security(self) -> None:
        peer_id = self.open_peer

        def job():
            key_id = self.client.current_key(peer_id)
            return (self.client.fingerprint_of(peer_id), self.client.fingerprint,
                    self.client.key_status(key_id) if key_id else None)

        def done(result) -> None:
            if self.open_peer == peer_id:
                self._draw_security(*result)

        self.ctx.submit(job, done, self._fail)

    def _draw_security(self, theirs: str, mine: str, key: Optional[dict]) -> None:
        for child in self.security.winfo_children():
            child.destroy()
        mono = ctk.CTkFont(family=MONO, size=11)

        def section(title: str, text: str) -> None:
            bold_label(self.security, title).pack(anchor="w", padx=14, pady=(12, 0))
            ctk.CTkLabel(self.security, text=text, font=mono, justify="left", text_color=MUTED).pack(anchor="w", padx=14)

        def lines(fingerprint: str) -> str:
            return "\n".join(fingerprint[i:i + 20].rstrip(":") for i in range(0, len(fingerprint), 20))

        section(f"{self.names[self.open_peer]}'s fingerprint", lines(theirs))
        section("Your fingerprint", lines(mine))
        ctk.CTkLabel(self.security, text="Compare these in person or by phone. If they match, nobody is in the middle.",
                     wraplength=230, justify="left", text_color=MUTED, font=ctk.CTkFont(size=12)).pack(
            anchor="w", padx=14, pady=(8, 0))
        if key is None:
            return section("Session key", "Created with your next message")
        section("Session key", f"ID      {key['key_id'][:16]}\nStatus  {key['status']}\n"
                               f"Until   {key['expires_at'][:16].replace('T', ' ')} UTC")
        ctk.CTkButton(self.security, text="Rotate key", command=lambda: self.rotate_key(key["key_id"]),
                      **SECONDARY_BTN).pack(fill="x", padx=14, pady=(12, 4))
        ctk.CTkButton(self.security, text="Revoke key", command=lambda: self._confirm_revoke(key["key_id"]),
                      **DANGER_BTN).pack(fill="x", padx=14, pady=(0, 14))

    def rotate_key(self, key_id: str) -> None:
        self._change_key(lambda: self.client.rotate_key(key_id),
                         "New session key in use. Earlier messages stay readable.")

    def _confirm_revoke(self, key_id: str) -> None:
        if messagebox.askyesno("Revoke this key?", "Messages sent with this key can no longer be opened by either of "
                               "you after the next login. This cannot be undone.", icon="warning"):
            self.revoke_key(key_id)

    def revoke_key(self, key_id: str) -> None:
        self._change_key(lambda: self.client.revoke_key(key_id, "revoked from the chat page"),
                         "Key revoked. Your next message will use a new one.")

    def _change_key(self, action, message: str) -> None:
        peer_id = self.open_peer

        def job() -> None:
            action()
            self.client.forget_active_key(peer_id)

        def done(_r) -> None:
            self._set_status(message, OK_COLOR)
            if self.open_peer == peer_id and self.security.winfo_manager():
                self._load_security()

        self.ctx.submit(job, done, self._fail)

    # ---------------------------------------------------------------------------

    def _fail(self, exc: Exception) -> None:
        self._set_status(f"Key problem: {exc}" if isinstance(exc, KMSError) else str(exc), ERR_COLOR)

    def _set_status(self, text: str, color=INFO_COLOR) -> None:
        self.status.configure(text=text, text_color=color)

    def destroy(self) -> None:
        self.after_cancel(self._after)
        super().destroy()
