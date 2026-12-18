"""Shared look and small helpers for all CustomTkinter pages of the suite."""

from __future__ import annotations

import sys
import tkinter as tk
import zlib
from datetime import datetime
from typing import Callable, Optional

import customtkinter as ctk

MONO = "Consolas" if sys.platform == "win32" else "Menlo" if sys.platform == "darwin" else "DejaVu Sans Mono"

# Dark navy palette
BG = "#0b101e"
SURFACE = "#151e2e"
SURFACE_HOVER = "#1f2838"
LINE = "#222b3d"
ACCENT = "#2b62e6"
ACCENT_HOVER = "#2453c4"
LINK = "#4d8bff"
GOLD = "#f2c230"
TEXT = "#f5f7fb"
MUTED = "#8b93a3"
AVATAR_COLORS = ("#0fa888", "#9013ab", "#f79a09", "#ef4056", "#3f4bb0", "#52c24f", "#0e8fc7", "#d9588b")

OK_COLOR = "#4cd07d"
ERR_COLOR = "#ff6b6b"
INFO_COLOR = MUTED
DANGER_BTN = {"fg_color": "#b3323c", "hover_color": "#8f2730"}
SECONDARY_BTN = {"fg_color": "#2a3447", "hover_color": "#36425a"}


def apply_theme() -> None:
    """Dark theme for every page. Call once, before creating any widget."""
    ctk.set_appearance_mode("Dark")
    ctk.set_default_color_theme("blue")
    button = {"fg_color": ACCENT, "hover_color": ACCENT_HOVER, "text_color": TEXT}
    changes = {
        "CTk": {"fg_color": BG},
        "CTkToplevel": {"fg_color": BG},
        "CTkFrame": {"corner_radius": 10, "fg_color": SURFACE, "top_fg_color": SURFACE, "border_color": LINE},
        "CTkButton": {**button, "corner_radius": 8},
        "CTkLabel": {"text_color": TEXT},
        "CTkEntry": {"corner_radius": 8, "border_width": 1, "fg_color": BG, "border_color": "#2a3447",
                     "text_color": TEXT, "placeholder_text_color": MUTED},
        "CTkTextbox": {"fg_color": BG, "text_color": TEXT},
        "CTkOptionMenu": {"fg_color": "#2a3447", "button_color": "#36425a", "button_hover_color": "#455372",
                          "text_color": TEXT},
        "CTkCheckBox": {"fg_color": ACCENT, "hover_color": ACCENT_HOVER, "text_color": TEXT},
        "CTkProgressBar": {"progress_color": ACCENT, "fg_color": "#2a3447"},
        "CTkSegmentedButton": {"fg_color": "#2a3447", "selected_color": ACCENT, "selected_hover_color": ACCENT_HOVER,
                               "unselected_color": "#2a3447", "unselected_hover_color": "#36425a",
                               "text_color": TEXT},
        "CTkScrollbar": {"button_color": "#2a3447", "button_hover_color": "#36425a"},
        "DropdownMenu": {"fg_color": SURFACE, "hover_color": "#2a3447", "text_color": TEXT},
    }
    for widget, values in changes.items():
        ctk.ThemeManager.theme[widget].update(values)


def circle(master, text: str, size: int, color: str, font_size: int, command: Optional[Callable] = None,
           hover: Optional[str] = None) -> ctk.CTkFrame:
    """A filled circle with centred text, optionally clickable."""
    frame = ctk.CTkFrame(master, width=size, height=size, corner_radius=size // 2, fg_color=color)
    ctk.CTkLabel(frame, text=text, height=font_size, text_color="white", fg_color="transparent",
                 font=ctk.CTkFont(size=font_size, weight="bold")).place(relx=0.5, rely=0.5, anchor="center")
    if command is not None:
        on_click(frame, command)
        frame.bind("<Enter>", lambda _e: frame.configure(fg_color=hover))
        frame.bind("<Leave>", lambda _e: frame.configure(fg_color=color))
    return frame


def avatar(master, name: str, size: int = 46) -> ctk.CTkFrame:
    """Coloured circle with the first letter of ``name`` (the same colour for the same name)."""
    color = AVATAR_COLORS[zlib.crc32(name.lower().encode("utf-8")) % len(AVATAR_COLORS)]
    return circle(master, name[:1].upper(), size, color, int(size * 0.4))


def shield_logo(master, size: int = 70, bg: str = BG) -> tk.Canvas:
    """The shield of the login page, drawn so that no image file is needed."""
    canvas = tk.Canvas(master, width=size, height=int(size * 1.15), bg=bg, highlightthickness=0)

    def outline(scale: float) -> list[tuple[float, float]]:
        right = [(0, 0), (0.43, 0.17), (0.43, 0.5), (0.39, 0.67), (0.28, 0.84), (0.14, 0.95), (0, 1)]
        points = right + [(-x, y) for x, y in reversed(right[1:-1])]
        return [(0.5 + x * scale, 0.5 + (y - 0.5) * scale) for x, y in points]

    def draw(points, color: str) -> None:
        canvas.create_polygon([c for x, y in points for c in (x * size, y * size * 1.1 + 2)], fill=color)

    draw(outline(1.0), LINK)
    inner = outline(0.8)
    draw([p for p in inner if p[0] <= 0.5 and p[1] < 0.5] + [(0.5, 0.5), (0.5 - 0.43 * 0.8, 0.5)][::-1], bg)
    draw([(0.5, 0.5), (0.5 + 0.43 * 0.8, 0.5)] + [p for p in inner if p[0] >= 0.5 and p[1] > 0.5], bg)
    return canvas


def on_click(widget, callback: Callable[[], None]) -> None:
    """Make a widget and everything inside it clickable."""
    widget.bind("<Button-1>", lambda _e: callback())
    for child in widget.winfo_children():
        if isinstance(child, ctk.CTkBaseClass) and not isinstance(child, ctk.CTkButton):
            on_click(child, callback)


def short_time(value: Optional[datetime]) -> str:
    """Local time today, otherwise the date."""
    if value is None:
        return ""
    local = value.astimezone()
    return f"{local:%H:%M}" if local.date() == datetime.now().date() else f"{local:%d/%m/%Y}"


def bold_label(master, text: str) -> ctk.CTkLabel:
    return ctk.CTkLabel(master, text=text, font=ctk.CTkFont(weight="bold"))


def set_text(box: ctk.CTkTextbox, text: str, readonly: bool = False) -> None:
    box.configure(state="normal")
    box.delete("1.0", "end")
    box.insert("1.0", text)
    if readonly:
        box.configure(state="disabled")


def fmt_size(n: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n} B"
