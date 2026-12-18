"""Secure Communication Suite: application entry point."""

from __future__ import annotations

from typing import Optional

import customtkinter as ctk

from gui.app_context import AppContext
from gui.auth_window import AuthFrame
from gui.chat_window import ChatFrame
from gui.gui_common import BG, ERR_COLOR, SECONDARY_BTN, SURFACE, SURFACE_HOVER, TEXT, apply_theme, avatar, shield_logo
from gui.kms_window import KMSFrame

APP_TITLE = "Secure Communication Suite"

# (sidebar label, frame class)
PAGES = [
    ("Chats", ChatFrame),
    ("Session keys", KMSFrame),
]


class MainFrame(ctk.CTkFrame):
    """Sidebar and pages. Created after login and destroyed at logout, with everything shown in it."""

    def __init__(self, master, context: AppContext) -> None:
        super().__init__(master, fg_color=BG, corner_radius=0)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        sidebar = ctk.CTkFrame(self, width=190, corner_radius=0)
        sidebar.grid(row=0, column=0, sticky="nsw")
        sidebar.grid_rowconfigure(len(PAGES) + 1, weight=1)
        brand = ctk.CTkFrame(sidebar, fg_color="transparent")
        brand.grid(row=0, column=0, padx=16, pady=(18, 16), sticky="w")
        shield_logo(brand, 30, SURFACE).pack(side="left")
        ctk.CTkLabel(brand, text="SecureApp", font=ctk.CTkFont(size=18, weight="bold")).pack(side="left", padx=10)

        content = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        content.grid(row=0, column=1, sticky="nsew")
        content.grid_columnconfigure(0, weight=1)
        content.grid_rowconfigure(0, weight=1)

        self.frames: dict[str, ctk.CTkFrame] = {}
        self.nav_buttons: dict[str, ctk.CTkButton] = {}
        for i, (label, cls) in enumerate(PAGES):
            page = ctk.CTkFrame(content, fg_color=BG, corner_radius=0)  # opaque: hides the pages below it
            page.grid(row=0, column=0, sticky="nsew")
            frame = cls(page, context=context)
            frame.pack(fill="both", expand=True, padx=20, pady=18)
            self.frames[label] = frame
            btn = ctk.CTkButton(sidebar, text=label, anchor="w", height=38, width=166, fg_color="transparent",
                                hover_color=SURFACE_HOVER, command=lambda name=label: self.show(name))
            btn.grid(row=i + 1, column=0, padx=12, pady=2, sticky="ew")
            self.nav_buttons[label] = btn

        user = ctk.CTkFrame(sidebar, fg_color="transparent")
        user.grid(row=len(PAGES) + 2, column=0, padx=14, pady=6, sticky="w")
        avatar(user, context.client.username, 34).pack(side="left")
        ctk.CTkLabel(user, text=context.client.username[:16], text_color=TEXT,
                     font=ctk.CTkFont(weight="bold")).pack(side="left", padx=10)
        ctk.CTkButton(sidebar, text="Log out", command=context.disconnect, **SECONDARY_BTN).grid(
            row=len(PAGES) + 3, column=0, padx=12, pady=(4, 16), sticky="ew")
        self.show(PAGES[0][0])

    def show(self, name: str) -> None:
        self.frames[name].master.tkraise()
        for label, btn in self.nav_buttons.items():
            btn.configure(fg_color=SURFACE_HOVER if label == name else "transparent")
        if hasattr(self.frames[name], "refresh"):
            self.frames[name].refresh()


class Shell(ctk.CTkFrame):
    """Shows the login page, or the application for the logged-in user."""

    def __init__(self, master, context: Optional[AppContext] = None) -> None:
        super().__init__(master, fg_color=BG, corner_radius=0)
        self.ctx = context or AppContext(self)
        self.ctx.on_logged_out = self._logged_out
        self.main: Optional[MainFrame] = None
        self.login = AuthFrame(self, self.ctx, on_login=self._logged_in)
        self.login.pack(fill="both", expand=True)

    def _logged_in(self) -> None:
        self.login.pack_forget()
        self.main = MainFrame(self, self.ctx)
        self.main.pack(fill="both", expand=True)

    def _logged_out(self, reason: str) -> None:
        if self.main is None:
            return
        self.main.destroy()
        self.main = None
        self.login.pack(fill="both", expand=True)
        self.login.show_status(reason, ERR_COLOR)

    def destroy(self) -> None:
        self.ctx.close()
        super().destroy()


class App(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1120x740")
        self.minsize(940, 640)
        Shell(self).pack(fill="both", expand=True)


def main() -> None:
    apply_theme()
    App().mainloop()


if __name__ == "__main__":
    main()
