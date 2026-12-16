"""CustomTkinter page for the Authentication module."""

from __future__ import annotations

import queue
import threading
from typing import Optional

import customtkinter as ctk

from app_context import AppContext
from authentication import AuthError, Session
from authentication.password_manager import MIN_PASSWORD_LENGTH
from gui_common import ERR_COLOR, INFO_COLOR, MONO, OK_COLOR, SECONDARY_BTN, bold_label


class AuthFrame(ctk.CTkFrame):
    needs_context = True

    def __init__(self, master, context: AppContext, **kwargs) -> None:
        super().__init__(master, fg_color="transparent", **kwargs)
        self.ctx = context
        self.mono = ctk.CTkFont(family=MONO, size=13)
        self._results: "queue.Queue[tuple]" = queue.Queue()
        self._busy = False

        self.grid_columnconfigure((0, 1), weight=1, uniform="col")
        self.grid_rowconfigure(2, weight=1)
        ctk.CTkLabel(self, text="Authentication", font=ctk.CTkFont(size=22, weight="bold")).grid(
            row=0, column=0, columnspan=2, sticky="w", padx=4, pady=(0, 8))
        self._build_register().grid(row=1, column=0, sticky="nsew", padx=(0, 6))
        self._build_login().grid(row=1, column=1, sticky="nsew", padx=(6, 0))
        self._build_account().grid(row=2, column=0, columnspan=2, sticky="nsew", pady=(12, 0))

        self.status = ctk.CTkLabel(self, text="Register a new account or log in.", text_color=INFO_COLOR,
                                   anchor="w", wraplength=820, justify="left")
        self.status.grid(row=3, column=0, columnspan=2, sticky="ew", padx=4, pady=(8, 0))
        context.subscribe(lambda _s: self._refresh())
        self._refresh()

    def _form(self, title: str, note: str) -> ctk.CTkFrame:
        card = ctk.CTkFrame(self)
        card.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(card, text=title, font=ctk.CTkFont(size=16, weight="bold")).grid(
            row=0, column=0, columnspan=2, sticky="w", padx=14, pady=(12, 0))
        ctk.CTkLabel(card, text=note, text_color=INFO_COLOR, anchor="w", justify="left", wraplength=380).grid(
            row=1, column=0, columnspan=2, sticky="ew", padx=14, pady=(0, 8))
        return card

    def _field(self, card, row: int, label: str, secret: bool = False) -> ctk.CTkEntry:
        ctk.CTkLabel(card, text=label).grid(row=row, column=0, sticky="w", padx=(14, 8), pady=4)
        entry = ctk.CTkEntry(card, show="•" if secret else "")
        entry.grid(row=row, column=1, sticky="ew", padx=(0, 14), pady=4)
        return entry

    def _build_register(self) -> ctk.CTkFrame:
        card = self._form("Register", f"Username: 3-32 letters, digits, _ . -   Password: at least "
                                      f"{MIN_PASSWORD_LENGTH} characters. An RSA key pair is created for you.")
        self.reg_user = self._field(card, 2, "Username")
        self.reg_pass = self._field(card, 3, "Password", secret=True)
        self.reg_pass2 = self._field(card, 4, "Confirm", secret=True)
        self.reg_btn = ctk.CTkButton(card, text="Create account", command=self._do_register)
        self.reg_btn.grid(row=5, column=1, sticky="e", padx=14, pady=(8, 14))
        return card

    def _build_login(self) -> ctk.CTkFrame:
        card = self._form("Log in", "Your password unlocks your private key for this session.")
        self.login_user = self._field(card, 2, "Username")
        self.login_pass = self._field(card, 3, "Password", secret=True)
        self.login_pass.bind("<Return>", lambda _e: self._login())
        self.login_btn = ctk.CTkButton(card, text="Log in", command=self._login)
        self.login_btn.grid(row=4, column=1, sticky="e", padx=14, pady=(8, 14))
        return card

    def _build_account(self) -> ctk.CTkFrame:
        card = ctk.CTkFrame(self)
        card.grid_columnconfigure(0, weight=1)
        bold_label(card, "Current session").grid(row=0, column=0, sticky="w", padx=14, pady=(12, 4))
        self.account_info = ctk.CTkLabel(card, text="", font=self.mono, anchor="nw", justify="left")
        self.account_info.grid(row=1, column=0, sticky="nsew", padx=14, pady=4)
        self.logout_btn = ctk.CTkButton(card, text="Log out", width=110, command=self._logout, **SECONDARY_BTN)
        self.logout_btn.grid(row=0, column=1, sticky="e", padx=14, pady=(12, 4))
        return card

    def _do_register(self) -> None:
        username, password = self.reg_user.get().strip(), self.reg_pass.get()
        if password != self.reg_pass2.get():
            return self._set_status("Passwords do not match.", ERR_COLOR)
        self._run("register", lambda: self.ctx.auth.register_user(username, password),
                  f"Creating account '{username}' (generating RSA key pair, hashing password)…")

    def _login(self) -> None:
        username, password = self.login_user.get().strip(), self.login_pass.get()
        self._run("login", lambda: self.ctx.auth.login_user(username, password), "Checking password…")

    def _logout(self) -> None:
        self.ctx.logout()
        self._set_status("Logged out. Session data cleared.", INFO_COLOR)

    def _run(self, kind: str, job, message: str) -> None:
        if self._busy:
            return
        self._busy = True
        self.reg_btn.configure(state="disabled")
        self.login_btn.configure(state="disabled")
        self._set_status(message, INFO_COLOR)

        def work() -> None:
            try:
                self._results.put((kind, job(), None))
            except AuthError as exc:
                self._results.put((kind, None, exc))
            except Exception as exc:  # never leave the GUI stuck
                self._results.put((kind, None, exc))

        threading.Thread(target=work, name=f"auth-{kind}", daemon=True).start()
        self.after(50, self._poll)

    def _poll(self) -> None:
        try:
            kind, result, error = self._results.get_nowait()
        except queue.Empty:
            self.after(50, self._poll)
            return
        self._busy = False
        self.reg_btn.configure(state="normal")
        self.login_btn.configure(state="normal")
        if error is not None:
            return self._set_status(f"✗ {error}", ERR_COLOR)
        if kind == "register":
            for e in (self.reg_pass, self.reg_pass2):
                e.delete(0, "end")
            self.login_user.delete(0, "end")
            self.login_user.insert(0, result.username)
            self._set_status(f"✓ Account '{result.username}' created. Public key fingerprint: "
                             f"{result.public_key_fingerprint[:19]}…  You can log in now.", OK_COLOR)
        else:
            self.login_pass.delete(0, "end")
            if self.ctx.session is not None:
                self.ctx.auth.logout_user(self.ctx.session)
            self.ctx.set_session(result)
            self._set_status(f"✓ Logged in as {result.username}. Your private key is unlocked for this session.",
                             OK_COLOR)

    def _refresh(self) -> None:
        session: Optional[Session] = self.ctx.session
        if session is None or not self.ctx.auth.is_authenticated(session):
            self.account_info.configure(text="Not logged in.", text_color=INFO_COLOR)
            self.logout_btn.configure(state="disabled")
            return
        user = self.ctx.auth.get_current_user(session)
        self.account_info.configure(text_color=OK_COLOR, text=(
            f"User        {user.username}  ({user.role})\n"
            f"User ID     {user.user_id}\n"
            f"Registered  {user.created_at:%Y-%m-%d %H:%M} UTC\n"
            f"Public key  {user.public_key_fingerprint}\n"
            f"Session     started {session.created_at:%H:%M:%S} UTC, ends by {session.expires_at:%H:%M} UTC "
            f"(30 min idle timeout)"))
        self.logout_btn.configure(state="normal")

    def _set_status(self, text: str, color=INFO_COLOR) -> None:
        self.status.configure(text=text, text_color=color)
