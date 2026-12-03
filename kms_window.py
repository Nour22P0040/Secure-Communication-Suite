"""CustomTkinter page for the Key Management System."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Optional

import customtkinter as ctk

import aes_cipher
from app_context import AppContext
from authentication import AuthError, NotAuthenticatedError, Session
from gui_common import ERR_COLOR, INFO_COLOR, MONO, OK_COLOR, SECONDARY_BTN, bold_label, get_text, set_text
from key_management import DistributionPackage, KeyStatus, KMSError

LIFETIMES = {"15 minutes": timedelta(minutes=15), "1 hour": timedelta(hours=1),
             "24 hours": timedelta(hours=24), "7 days": timedelta(days=7)}
NO_KEYS = "(no keys)"


class KMSFrame(ctk.CTkFrame):
    needs_context = True

    def __init__(self, master, context: AppContext, **kwargs) -> None:
        super().__init__(master, fg_color="transparent", **kwargs)
        self.ctx = context
        self.mono = ctk.CTkFont(family=MONO, size=13)
        self._keys: dict[str, KeyStatus] = {}  # menu label -> status

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)
        ctk.CTkLabel(self, text="Key Management System", font=ctk.CTkFont(size=22, weight="bold")).grid(
            row=0, column=0, sticky="w", padx=4, pady=(0, 4))
        self.banner = ctk.CTkLabel(self, text="", anchor="w")
        self.banner.grid(row=1, column=0, sticky="ew", padx=4, pady=(0, 6))
        self._build_key_bar().grid(row=2, column=0, sticky="ew", pady=(0, 10))

        tabs = ctk.CTkTabview(self)
        tabs.grid(row=3, column=0, sticky="nsew")
        self._build_manage_tab(tabs.add("Manage key"))
        self._build_message_tab(tabs.add("Messages"))
        self._build_package_tab(tabs.add("Distribution"))

        self.status = ctk.CTkLabel(self, text="", text_color=INFO_COLOR, anchor="w", wraplength=820, justify="left")
        self.status.grid(row=4, column=0, sticky="ew", padx=4, pady=(8, 0))
        context.subscribe(lambda _s: self._refresh())
        self._refresh()

    def _build_key_bar(self) -> ctk.CTkFrame:
        bar = ctk.CTkFrame(self)
        bar.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(bar, text="Recipient").grid(row=0, column=0, padx=(14, 6), pady=(12, 4), sticky="w")
        self.recipient_entry = ctk.CTkEntry(bar, placeholder_text="username of the person to talk to")
        self.recipient_entry.grid(row=0, column=1, sticky="ew", pady=(12, 4))
        self.lifetime_menu = ctk.CTkOptionMenu(bar, values=list(LIFETIMES), width=110)
        self.lifetime_menu.set("1 hour")
        self.lifetime_menu.grid(row=0, column=2, padx=8, pady=(12, 4))
        self.create_btn = ctk.CTkButton(bar, text="Create session key", width=150, command=self._create)
        self.create_btn.grid(row=0, column=3, padx=(0, 14), pady=(12, 4))

        ctk.CTkLabel(bar, text="Fingerprint").grid(row=1, column=0, padx=(14, 6), pady=4, sticky="w")
        self.fp_entry = ctk.CTkEntry(bar, placeholder_text="optional: recipient's public-key fingerprint, "
                                                           "checked before the key is wrapped")
        self.fp_entry.grid(row=1, column=1, columnspan=3, sticky="ew", padx=(0, 14), pady=4)

        ctk.CTkLabel(bar, text="Session key").grid(row=2, column=0, padx=(14, 6), pady=(4, 12), sticky="w")
        self.key_menu = ctk.CTkOptionMenu(bar, values=[NO_KEYS], command=lambda _v: self._show_selected())
        self.key_menu.grid(row=2, column=1, columnspan=2, sticky="ew", pady=(4, 12))
        ctk.CTkButton(bar, text="Refresh", width=150, command=self._refresh, **SECONDARY_BTN).grid(
            row=2, column=3, padx=(0, 14), pady=(4, 12))
        return bar

    def _build_manage_tab(self, tab) -> None:
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(0, weight=1)
        self.details = ctk.CTkTextbox(tab, font=self.mono, state="disabled", wrap="none")
        self.details.grid(row=0, column=0, sticky="nsew", padx=6, pady=(4, 6))
        row = ctk.CTkFrame(tab, fg_color="transparent")
        row.grid(row=1, column=0, sticky="ew", padx=6, pady=(0, 6))
        row.grid_columnconfigure(2, weight=1)
        ctk.CTkButton(row, text="Rotate", width=100, command=self._rotate).grid(row=0, column=0, padx=(0, 8))
        ctk.CTkLabel(row, text="Reason").grid(row=0, column=1, padx=(8, 6))
        self.reason_entry = ctk.CTkEntry(row, placeholder_text="why the key is revoked (e.g. device lost)")
        self.reason_entry.grid(row=0, column=2, sticky="ew")
        ctk.CTkButton(row, text="Revoke", width=100, fg_color=ERR_COLOR, hover_color=("#8c1d17", "#d94f4f"),
                      command=self._revoke).grid(row=0, column=3, padx=(8, 0))

    def _build_message_tab(self, tab) -> None:
        tab.grid_columnconfigure((0, 1), weight=1, uniform="col")
        tab.grid_rowconfigure(1, weight=1)
        bold_label(tab, "Plaintext").grid(row=0, column=0, sticky="w", padx=6)
        self.plain_box = ctk.CTkTextbox(tab, wrap="word")
        self.plain_box.grid(row=1, column=0, sticky="nsew", padx=6, pady=2)
        bold_label(tab, "Encrypted message (Base64: nonce ‖ ciphertext ‖ tag)").grid(row=0, column=1, sticky="w", padx=6)
        self.msg_box = ctk.CTkTextbox(tab, wrap="char", font=self.mono)
        self.msg_box.grid(row=1, column=1, sticky="nsew", padx=6, pady=2)
        row = ctk.CTkFrame(tab, fg_color="transparent")
        row.grid(row=2, column=0, columnspan=2, sticky="ew", padx=6, pady=8)
        ctk.CTkButton(row, text="Encrypt  →", width=110, command=self._encrypt).pack(side="left")
        ctk.CTkButton(row, text="←  Decrypt", width=110, command=self._decrypt).pack(side="left", padx=8)
        bold_label(tab, "Recovered plaintext").grid(row=3, column=0, columnspan=2, sticky="w", padx=6)
        self.recovered_box = ctk.CTkTextbox(tab, height=70, wrap="word", state="disabled")
        self.recovered_box.grid(row=4, column=0, columnspan=2, sticky="ew", padx=6, pady=(2, 6))

    def _build_package_tab(self, tab) -> None:
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)
        ctk.CTkLabel(tab, text="The owner exports the package (session key wrapped with the recipient's public key, "
                               "RSA-OAEP); the recipient pastes it here and receives the key.",
                     text_color=INFO_COLOR, anchor="w", justify="left", wraplength=780).grid(
            row=0, column=0, sticky="ew", padx=6, pady=(4, 6))
        self.package_box = ctk.CTkTextbox(tab, wrap="char", font=self.mono)
        self.package_box.grid(row=1, column=0, sticky="nsew", padx=6)
        row = ctk.CTkFrame(tab, fg_color="transparent")
        row.grid(row=2, column=0, sticky="ew", padx=6, pady=8)
        ctk.CTkButton(row, text="Export package (owner)", command=self._export_package).pack(side="left")
        ctk.CTkButton(row, text="Receive package (recipient)", command=self._receive_package).pack(side="left", padx=8)

    def _session(self) -> Optional[Session]:
        if not self.ctx.logged_in():
            if self.ctx.session is not None:  # timed out
                self.ctx.set_session(None)
            self._set_status("Log in on the Authentication page first.", ERR_COLOR)
            return None
        return self.ctx.session

    def _selected(self) -> Optional[KeyStatus]:
        return self._keys.get(self.key_menu.get())

    def _label(self, s: KeyStatus, me: str) -> str:
        peer = self.ctx.username_of(s.recipient_id if s.owner_id == me else s.owner_id)
        arrow = "→" if s.owner_id == me else "←"
        return f"{s.key_id[:8]}  {arrow} {peer}  [{s.status}]  expires {s.expires_at:%m-%d %H:%M} UTC"

    def _refresh(self, select: Optional[str] = None) -> None:
        logged_in = self.ctx.logged_in()
        self.banner.configure(
            text=f"Logged in as {self.ctx.session.username}" if logged_in
            else "Not logged in: open the Authentication page and log in to manage keys.",
            text_color=OK_COLOR if logged_in else ERR_COLOR)
        self.create_btn.configure(state="normal" if logged_in else "disabled")
        self._keys = {}
        if logged_in:
            me = self.ctx.session.user_id
            for s in self.ctx.kms.list_keys(self.ctx.session):
                self._keys[self._label(s, me)] = s
        labels = list(self._keys) or [NO_KEYS]
        self.key_menu.configure(values=labels)
        chosen = next((l for l, s in self._keys.items() if s.key_id == select), None)
        if chosen is None and self.key_menu.get() not in labels:
            chosen = labels[0]
        if chosen is not None:
            self.key_menu.set(chosen)
        self._show_selected()

    def _show_selected(self) -> None:
        s = self._selected()
        if s is None:
            return set_text(self.details, "No session key selected.", readonly=True)
        lines = [
            f"Key ID      {s.key_id}",
            f"Algorithm   {s.algorithm} (wrapped with RSA-OAEP-SHA256)",
            f"Owner       {self.ctx.username_of(s.owner_id)}",
            f"Recipient   {self.ctx.username_of(s.recipient_id)}",
            f"Status      {s.status}",
            f"Created     {s.created_at:%Y-%m-%d %H:%M:%S} UTC",
            f"Expires     {s.expires_at:%Y-%m-%d %H:%M:%S} UTC",
        ]
        if s.revoked_at:
            lines.append(f"Revoked     {s.revoked_at:%Y-%m-%d %H:%M:%S} UTC  reason: {s.revocation_reason}")
        if s.replaces:
            lines.append(f"Replaces    {s.replaces}")
        if s.replaced_by:
            lines.append(f"Replaced by {s.replaced_by}")
        lines.append("")
        lines.append("Allowed: " + ("encrypt + decrypt" if s.usable_for_encryption
                                    else "decrypt earlier messages only" if s.usable_for_decryption else "nothing"))
        set_text(self.details, "\n".join(lines), readonly=True)

    def _guard(self, action):
        """Run a KMS call and report errors in the status line."""
        try:
            return action()
        except NotAuthenticatedError as exc:
            self.ctx.set_session(None)
            self._set_status(f"✗ {exc}", ERR_COLOR)
        except (KMSError, AuthError, ValueError, aes_cipher.DecryptionError) as exc:
            self._set_status(f"✗ {exc}", ERR_COLOR)
        return None

    def _create(self) -> None:
        session = self._session()
        recipient = self.recipient_entry.get().strip()
        if session is None:
            return
        if not recipient:
            return self._set_status("Enter the recipient's username.", ERR_COLOR)
        fp = self.fp_entry.get().strip() or None
        result = self._guard(lambda: self.ctx.kms.create_session(
            session, recipient, LIFETIMES[self.lifetime_menu.get()], recipient_fingerprint=fp))
        if result:
            record, key = result
            self._refresh(select=record.key_id)
            self._set_status(f"✓ Session key {record.key_id[:8]} created for {recipient} (key check value "
                             f"{aes_cipher.key_fingerprint(key)}). Stored only wrapped with RSA-OAEP.", OK_COLOR)

    def _rotate(self) -> None:
        session, s = self._session(), self._selected()
        if session is None or s is None:
            return
        result = self._guard(lambda: self.ctx.kms.rotate_session_key(session, s.key_id))
        if result:
            self._refresh(select=result[0].key_id)
            self._set_status(f"✓ Key {s.key_id[:8]} rotated → new key {result[0].key_id[:8]}. "
                             "The old key can still decrypt earlier messages.", OK_COLOR)

    def _revoke(self) -> None:
        session, s = self._session(), self._selected()
        if session is None or s is None:
            return
        reason = self.reason_entry.get().strip()
        if not reason:
            return self._set_status("Enter a reason for the revocation.", ERR_COLOR)
        if self._guard(lambda: self.ctx.kms.revoke_session_key(session, s.key_id, reason)):
            self.reason_entry.delete(0, "end")
            self._refresh(select=s.key_id)
            self._set_status(f"✓ Key {s.key_id[:8]} revoked. It can no longer be used or retrieved.", OK_COLOR)

    def _encrypt(self) -> None:
        session, s = self._session(), self._selected()
        if session is None or s is None:
            return
        msg = self._guard(lambda: self.ctx.kms.encrypt_message(session, s.key_id, get_text(self.plain_box)))
        if msg:
            set_text(self.msg_box, aes_cipher.b64encode(msg.to_bytes()))
            self._set_status(f"✓ Encrypted with session key {s.key_id[:8]} (fresh 96-bit nonce).", OK_COLOR)

    def _decrypt(self) -> None:
        session, s = self._session(), self._selected()
        if session is None or s is None:
            return
        try:
            msg = aes_cipher.EncryptedMessage.from_bytes(aes_cipher.b64decode(get_text(self.msg_box)))
        except (ValueError, aes_cipher.DecryptionError):
            return self._set_status("The encrypted message must be valid Base64.", ERR_COLOR)
        data = self._guard(lambda: self.ctx.kms.decrypt_message(session, s.key_id, msg))
        if data is None:
            set_text(self.recovered_box, "", readonly=True)
            return
        set_text(self.recovered_box, data.decode("utf-8", errors="replace"), readonly=True)
        self._set_status("✓ Decrypted and authenticated.", OK_COLOR)

    def _export_package(self) -> None:
        session, s = self._session(), self._selected()
        if session is None or s is None:
            return
        package = self._guard(lambda: self.ctx.kms.distribute_session_key(session, s.key_id))
        if package:
            set_text(self.package_box, json.dumps(package.to_dict(), indent=2))
            self._set_status("✓ Package ready. It contains only the wrapped key; only the recipient can open it.",
                             OK_COLOR)

    def _receive_package(self) -> None:
        session = self._session()
        if session is None:
            return
        try:
            package = DistributionPackage.from_dict(json.loads(get_text(self.package_box)))
        except (json.JSONDecodeError, KMSError, AttributeError):
            return self._set_status("✗ The package is not valid JSON from 'Export package'.", ERR_COLOR)
        key = self._guard(lambda: self.ctx.kms.receive_session_key(session, package))
        if key:
            self._refresh(select=package.key_id)
            self._set_status(f"✓ Session key {package.key_id[:8]} received and unwrapped with your private key "
                             f"(key check value {aes_cipher.key_fingerprint(key)}).", OK_COLOR)

    def _set_status(self, text: str, color=INFO_COLOR) -> None:
        self.status.configure(text=text, text_color=color)
