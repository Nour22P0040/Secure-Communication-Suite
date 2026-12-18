"""Session keys page: every key the logged-in user shares, with rotation and revocation."""

from __future__ import annotations

from typing import Optional

import customtkinter as ctk

from gui.app_context import AppContext
from gui.gui_common import DANGER_BTN, ERR_COLOR, INFO_COLOR, MONO, OK_COLOR, SECONDARY_BTN, set_text

NO_KEYS = "(no keys yet: a key is created with the first message of a chat)"
ALLOWED = {"active": "encrypt and decrypt", "rotated": "decrypt earlier messages only",
           "expired": "decrypt earlier messages only", "revoked": "nothing"}


def _when(value: str) -> str:
    return value[:19].replace("T", " ") + " UTC"


class KMSFrame(ctk.CTkFrame):
    def __init__(self, master, context: AppContext, **kwargs) -> None:
        super().__init__(master, fg_color="transparent", **kwargs)
        self.ctx = context
        self.client = context.client
        self._keys: dict[str, dict] = {}  # menu label -> key metadata

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)
        ctk.CTkLabel(self, text="Session Keys", font=ctk.CTkFont(size=24, weight="bold")).grid(
            row=0, column=0, sticky="w")
        ctk.CTkLabel(self, text="Each chat uses its own AES-256 key. It is generated on the sender's computer, signed "
                                "with RSA-PSS and wrapped with RSA-OAEP for both users. The server stores only the "
                                "wrapped copies.", text_color=INFO_COLOR, wraplength=820, justify="left").grid(
            row=1, column=0, sticky="w", pady=(4, 10))
        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.grid(row=2, column=0, sticky="ew", pady=(0, 8))
        bar.grid_columnconfigure(0, weight=1)
        self.key_menu = ctk.CTkOptionMenu(bar, values=[NO_KEYS], command=lambda _v: self._show())
        self.key_menu.grid(row=0, column=0, sticky="ew")
        ctk.CTkButton(bar, text="Refresh", width=90, command=self.refresh, **SECONDARY_BTN).grid(
            row=0, column=1, padx=(8, 0))
        self.details = ctk.CTkTextbox(self, font=ctk.CTkFont(family=MONO, size=13), state="disabled", wrap="word")
        self.details.grid(row=3, column=0, sticky="nsew")

        actions = ctk.CTkFrame(self, fg_color="transparent")
        actions.grid(row=4, column=0, sticky="ew", pady=(10, 0))
        actions.grid_columnconfigure(1, weight=1)
        self.rotate_btn = ctk.CTkButton(actions, text="Rotate", width=100, command=self._rotate)
        self.rotate_btn.grid(row=0, column=0, padx=(0, 16))
        self.reason_entry = ctk.CTkEntry(actions, placeholder_text="reason for revoking (e.g. device lost)")
        self.reason_entry.grid(row=0, column=1, sticky="ew")
        self.revoke_btn = ctk.CTkButton(actions, text="Revoke", width=100, command=self._revoke, **DANGER_BTN)
        self.revoke_btn.grid(row=0, column=2, padx=(8, 0))
        self.status = ctk.CTkLabel(self, text="", anchor="w", wraplength=820, justify="left")
        self.status.grid(row=5, column=0, sticky="ew", pady=(8, 0))
        self._show()

    def refresh(self, select: Optional[str] = None) -> None:
        """Reload the keys (also called whenever the page is opened)."""
        def done(keys: list[dict]) -> None:
            current = select or (self._selected() or {}).get("key_id")
            self._keys = {self._label(k): k for k in keys}
            labels = list(self._keys) or [NO_KEYS]
            self.key_menu.configure(values=labels)
            self.key_menu.set(next((l for l, k in self._keys.items() if k["key_id"] == current), labels[0]))
            self._show()

        self.ctx.submit(self.client.list_keys, done, self._fail)

    def _label(self, k: dict) -> str:
        peer = k["recipient"] if k["owner_id"] == self.client.user_id else k["owner"]
        return f"{peer}   {k['key_id'][:8]}   [{k['status']}]"

    def _selected(self) -> Optional[dict]:
        return self._keys.get(self.key_menu.get())

    def _show(self) -> None:
        k = self._selected()
        self.rotate_btn.configure(state="normal" if k and k["status"] in ("active", "expired") else "disabled")
        self.revoke_btn.configure(state="normal" if k and k["status"] != "revoked" else "disabled")
        if k is None:
            return set_text(self.details, "", readonly=True)
        lines = [f"Key ID       {k['key_id']}", f"Algorithm    {k['algorithm']}, wrapped with RSA-OAEP-SHA256",
                 f"Started by   {k['owner']}", f"Shared with  {k['recipient']}", f"Status       {k['status']}",
                 f"Created      {_when(k['created_at'])}", f"Expires      {_when(k['expires_at'])}"]
        if k["revoked_at"]:
            lines.append(f"Revoked      {_when(k['revoked_at'])}, reason: {k['revocation_reason']}")
        if k["replaces"]:
            lines.append(f"Replaces     {k['replaces']}")
        if k["replaced_by"]:
            lines.append(f"Replaced by  {k['replaced_by']}")
        lines += ["", f"Allowed      {ALLOWED[k['status']]}"]
        set_text(self.details, "\n".join(lines), readonly=True)

    def _rotate(self) -> None:
        key = self._selected()
        if not key:
            return

        def done(new: dict) -> None:
            self._set_status(f"Key rotated. The new key is {new['key_id'][:8]}.", OK_COLOR)
            self.refresh(select=new["key_id"])

        self.ctx.submit(lambda: self.client.rotate_key(key["key_id"]), done, self._fail)

    def _revoke(self) -> None:
        key, reason = self._selected(), self.reason_entry.get().strip()
        if not key:
            return
        if not reason:
            return self._set_status("Enter a reason for revoking the key.", ERR_COLOR)

        def done(_r) -> None:
            self.reason_entry.delete(0, "end")
            self._set_status("Key revoked. Messages sent with it can no longer be opened after the next login.",
                             OK_COLOR)
            self.refresh(select=key["key_id"])

        self.ctx.submit(lambda: self.client.revoke_key(key["key_id"], reason), done, self._fail)

    def _fail(self, exc: Exception) -> None:
        self._set_status(str(exc), ERR_COLOR)

    def _set_status(self, text: str, color=INFO_COLOR) -> None:
        self.status.configure(text=text, text_color=color)
