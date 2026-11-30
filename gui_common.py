"""Shared look and small helpers for all CustomTkinter pages of the suite."""

from __future__ import annotations

import sys

import customtkinter as ctk

MONO = "Consolas" if sys.platform == "win32" else "Menlo" if sys.platform == "darwin" else "DejaVu Sans Mono"
OK_COLOR = ("#1b7f3b", "#4cd07d")
ERR_COLOR = ("#b3261e", "#ff6b6b")
INFO_COLOR = ("gray30", "gray70")
SECONDARY_BTN = {"fg_color": "gray40", "hover_color": "gray30"}


def bold_label(master, text: str) -> ctk.CTkLabel:
    return ctk.CTkLabel(master, text=text, font=ctk.CTkFont(weight="bold"))


def set_entry(entry: ctk.CTkEntry, text: str) -> None:
    """Replace an entry's text, even if the entry is read-only."""
    state = entry.cget("state")
    entry.configure(state="normal")
    entry.delete(0, "end")
    entry.insert(0, text)
    entry.configure(state=state)


def set_text(box: ctk.CTkTextbox, text: str, readonly: bool = False) -> None:
    box.configure(state="normal")
    box.delete("1.0", "end")
    box.insert("1.0", text)
    if readonly:
        box.configure(state="disabled")


def get_text(box: ctk.CTkTextbox) -> str:
    return box.get("1.0", "end-1c")


def fmt_size(n: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n} B"
