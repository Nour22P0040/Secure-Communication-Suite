"""Secure Communication Suite: application entry point."""

from __future__ import annotations

import customtkinter as ctk

from aes_window import AESFrame
from app_context import AppContext
from auth_window import AuthFrame
from chat_window import ChatFrame
from hashing_window import HashFrame
from kms_window import KMSFrame
from rsa_window import RSAFrame

APP_TITLE = "Secure Communication Suite"

# (sidebar label, frame class)
PAGES = [
    ("AES-256-GCM", AESFrame),
    ("RSA-OAEP", RSAFrame),
    ("SHA-256", HashFrame),
    ("Authentication", AuthFrame),
    ("Key Management", KMSFrame),
    ("Secure Chat", ChatFrame),
]


class App(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1100x740")
        self.minsize(900, 620)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        sidebar = ctk.CTkFrame(self, width=200, corner_radius=0)
        sidebar.grid(row=0, column=0, sticky="nsw")
        sidebar.grid_rowconfigure(len(PAGES) + 2, weight=1)
        ctk.CTkLabel(sidebar, text="🔐 SCS", font=ctk.CTkFont(size=24, weight="bold")).grid(
            row=0, column=0, padx=20, pady=(24, 2), sticky="w")
        ctk.CTkLabel(sidebar, text="CSE461 Cryptography", text_color=("gray35", "gray65")).grid(
            row=1, column=0, padx=20, pady=(0, 20), sticky="w")

        content = ctk.CTkFrame(self, fg_color="transparent")
        content.grid(row=0, column=1, sticky="nsew", padx=20, pady=20)
        content.grid_columnconfigure(0, weight=1)
        content.grid_rowconfigure(0, weight=1)

        self.context = AppContext()
        self.frames: dict[str, ctk.CTkFrame] = {}
        self.nav_buttons: dict[str, ctk.CTkButton] = {}
        for i, (label, cls) in enumerate(PAGES):
            frame = cls(content, context=self.context) if getattr(cls, "needs_context", False) else cls(content)
            frame.grid(row=0, column=0, sticky="nsew")
            self.frames[label] = frame
            btn = ctk.CTkButton(sidebar, text=label, anchor="w", height=36,
                                fg_color="transparent", text_color=("gray10", "gray90"),
                                hover_color=("gray75", "gray25"),
                                command=lambda name=label: self.show(name))
            btn.grid(row=i + 2, column=0, padx=12, pady=3, sticky="ew")
            self.nav_buttons[label] = btn

        ctk.CTkLabel(sidebar, text="Appearance").grid(row=len(PAGES) + 3, column=0, padx=20, sticky="w")
        ctk.CTkOptionMenu(sidebar, values=["System", "Dark", "Light"],
                          command=ctk.set_appearance_mode).grid(row=len(PAGES) + 4, column=0,
                                                                padx=20, pady=(4, 20), sticky="ew")
        self.show(PAGES[0][0])

    def show(self, name: str) -> None:
        self.frames[name].tkraise()
        for label, btn in self.nav_buttons.items():
            btn.configure(fg_color=("gray75", "gray25") if label == name else "transparent")


def main() -> None:
    ctk.set_appearance_mode("System")
    ctk.set_default_color_theme("blue")
    App().mainloop()


if __name__ == "__main__":
    main()
