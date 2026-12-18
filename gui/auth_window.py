"""Login and sign-up page: nothing else in the application opens before it succeeds."""

from __future__ import annotations

from tkinter import messagebox
from typing import Callable, Optional

import customtkinter as ctk

from gui.app_context import AppContext
from gui.gui_common import (
    BG, ERR_COLOR, GOLD, INFO_COLOR, LINK, MONO, MUTED, SURFACE, SURFACE_HOVER, TEXT, shield_logo,
)
from networking.client import DEFAULT_PORT

FORM_WIDTH = 460


class AuthFrame(ctk.CTkFrame):
    def __init__(self, master, context: AppContext, on_login: Callable[[], None], **kwargs) -> None:
        super().__init__(master, fg_color=BG, corner_radius=0, **kwargs)
        self.ctx = context
        self.on_login = on_login
        self.signing_up = False
        self.confirm_server: Callable[[str], bool] = self._ask_trust

        form = ctk.CTkFrame(self, fg_color="transparent", width=FORM_WIDTH)
        form.place(relx=0.5, rely=0.48, anchor="center")
        shield_logo(form).pack()
        ctk.CTkLabel(form, text="SecureApp", font=ctk.CTkFont(size=28, weight="bold")).pack(pady=(10, 0))
        ctk.CTkLabel(form, text="Your security starts here", text_color=MUTED).pack(pady=(0, 18))
        self.title = ctk.CTkLabel(form, text="", font=ctk.CTkFont(size=22, weight="bold"))
        self.title.pack(anchor="w")
        self.subtitle = ctk.CTkLabel(form, text="", text_color=MUTED)
        self.subtitle.pack(anchor="w", pady=(0, 8))

        self.user_row, self.user_entry = self._field(form, "👤", "Username")
        self.pass_row, self.pass_entry = self._field(form, "🔒", "Password", secret=True)
        self.repeat_row, self.repeat_entry = self._field(form, "🔒", "Repeat password", secret=True)
        self.user_row.pack(pady=6)
        self.pass_row.pack(pady=6)

        self.submit_btn = ctk.CTkButton(form, text="", width=FORM_WIDTH, height=44, corner_radius=12, text_color=GOLD,
                                        font=ctk.CTkFont(size=14, weight="bold"), command=self.submit)
        self.submit_btn.pack(pady=(14, 6))
        self.status = ctk.CTkLabel(form, text="", wraplength=FORM_WIDTH, justify="center")
        self.status.pack()

        switch = ctk.CTkFrame(form, fg_color="transparent")
        switch.pack(pady=(2, 0))
        self.switch_text = ctk.CTkLabel(switch, text="", text_color=MUTED)
        self.switch_text.pack(side="left")
        self.switch_btn = self._link(switch, "", self._switch)
        self.switch_btn.pack(side="left", padx=4)
        self._link(form, "Server settings", self._toggle_server).pack(pady=(6, 0))
        self._build_server(form)
        self._show_mode()

    @staticmethod
    def _link(master, text: str, command) -> ctk.CTkButton:
        return ctk.CTkButton(master, text=text, width=20, height=24, fg_color="transparent", hover_color=SURFACE,
                             text_color=LINK, font=ctk.CTkFont(weight="bold"), command=command)

    def _field(self, master, icon: str, hint: str, secret: bool = False) -> tuple[ctk.CTkFrame, ctk.CTkEntry]:
        row = ctk.CTkFrame(master, fg_color=SURFACE, corner_radius=12)
        ctk.CTkLabel(row, text=icon, text_color=LINK, width=24, font=ctk.CTkFont(size=16)).pack(
            side="left", padx=(12, 2), pady=6)
        entry = ctk.CTkEntry(row, placeholder_text=hint, width=FORM_WIDTH - 84, height=34, border_width=0,
                             fg_color=SURFACE, show="•" if secret else "")
        entry.pack(side="left", pady=5)
        entry.bind("<Return>", lambda _e: self.submit())
        eye = ctk.CTkButton(row, text="👁" if secret else "", width=34, fg_color="transparent", text_color=MUTED,
                            hover_color=SURFACE_HOVER if secret else SURFACE)
        eye.pack(side="left", padx=(0, 8))
        if secret:
            eye.configure(command=lambda: self._toggle_secret(entry, eye))
        else:
            eye.configure(state="disabled")
        return row, entry

    @staticmethod
    def _toggle_secret(entry: ctk.CTkEntry, eye: ctk.CTkButton) -> None:
        hidden = entry.cget("show") != ""
        entry.configure(show="" if hidden else "•")
        eye.configure(text_color=TEXT if hidden else MUTED)

    def _build_server(self, form) -> None:
        self.server_row = ctk.CTkFrame(form, width=FORM_WIDTH)
        self.server_row.grid_columnconfigure(1, weight=1)
        self.host_entry = ctk.CTkEntry(self.server_row)
        self.port_entry = ctk.CTkEntry(self.server_row)
        self.fp_entry = ctk.CTkEntry(self.server_row, width=FORM_WIDTH - 120, font=ctk.CTkFont(family=MONO, size=12),
                                     placeholder_text="only needed to replace the saved one")
        self.host_entry.insert(0, "127.0.0.1")
        self.port_entry.insert(0, str(DEFAULT_PORT))
        for i, (label, entry) in enumerate((("Server", self.host_entry), ("Port", self.port_entry),
                                            ("Fingerprint", self.fp_entry))):
            ctk.CTkLabel(self.server_row, text=label, text_color=MUTED).grid(row=i, column=0, padx=12, pady=4, sticky="w")
            entry.grid(row=i, column=1, padx=(0, 12), pady=4, sticky="ew")

    def _toggle_server(self) -> None:
        if self.server_row.winfo_manager():
            self.server_row.pack_forget()
        else:
            self.server_row.pack(pady=(4, 0))

    def _switch(self) -> None:
        self.signing_up = not self.signing_up
        self.show_status("")
        self._show_mode()

    def _show_mode(self) -> None:
        up = self.signing_up
        self.title.configure(text="Create Account" if up else "Welcome Back")
        self.subtitle.configure(text="Your encryption keys are created on this computer" if up
                                else "Login to your account")
        self.submit_btn.configure(text="SIGN UP" if up else "LOGIN")
        self.switch_text.configure(text="Already have an account?" if up else "Don't have an account?")
        self.switch_btn.configure(text="Login" if up else "Sign Up")
        if up:
            self.repeat_row.pack(pady=6, after=self.pass_row)
        else:
            self.repeat_row.pack_forget()

    def submit(self) -> None:
        if self.submit_btn.cget("state") == "disabled":
            return
        username, password = self.user_entry.get().strip(), self.pass_entry.get()
        if not username or not password:
            return self._fail("Enter your username and password.")
        if self.signing_up and password != self.repeat_entry.get():
            return self._fail("Passwords do not match.")
        try:
            address = (self.host_entry.get().strip(), int(self.port_entry.get().strip()))
        except ValueError:
            return self._fail("The server port must be a number.")
        self.submit_btn.configure(state="disabled")
        self.show_status("Creating your keys and account…" if self.signing_up else "Logging in…")

        def account() -> None:
            client, sign_up = self.ctx.client, self.signing_up

            def job() -> None:
                if sign_up:
                    client.register(username, password)
                client.login(username, password)

            self.ctx.submit(job, lambda _r: self._done(), self._fail)

        fingerprint: Optional[str] = self.fp_entry.get().strip() or None
        if self.ctx.client is not None and self.ctx.address == address and fingerprint is None \
                and not self.ctx.client.conn.channel.closed:
            return account()
        if self.ctx.client is not None:
            self.ctx.disconnect()
            self.show_status("Connecting…")
        self.ctx.connect(*address, fingerprint, self.confirm_server, account, self._fail)

    def _done(self) -> None:
        for entry in (self.pass_entry, self.repeat_entry):
            entry.delete(0, "end")
            entry.configure(show="•")
        self.submit_btn.configure(state="normal")
        self.show_status("")
        self.signing_up = False
        self._show_mode()
        self.on_login()

    def _fail(self, error) -> None:
        self.submit_btn.configure(state="normal")
        if isinstance(error, OSError):
            error = (f"Cannot reach the server at {self.host_entry.get()}:{self.port_entry.get()}. "
                     "Start it with: python -m networking.server")
        self.show_status(str(error), ERR_COLOR)

    @staticmethod
    def _ask_trust(fingerprint: str) -> bool:
        return messagebox.askyesno(
            "Trust this server?", f"This is the first connection to this server.\n\nIts key fingerprint is:\n"
            f"{fingerprint}\n\nCompare it with the one shown in the server window. Is it the same?")

    def show_status(self, text: str, color=INFO_COLOR) -> None:
        self.status.configure(text=text, text_color=color)
