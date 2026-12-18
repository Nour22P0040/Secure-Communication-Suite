"""One hidden Tk window for all GUI tests.

Creating many Tk interpreters in one process fails now and then on Windows ("Can't find a usable init.tcl"),
which made GUI tests fail or skip at random.
"""

import time
import tkinter as tk
import unittest

import customtkinter as ctk

from gui.gui_common import apply_theme

_root = None


def get_root() -> ctk.CTk:
    """The shared window, emptied. Skips the test if there is no display."""
    global _root
    if _root is None:
        apply_theme()
        error = None
        for _attempt in range(5):
            try:
                _root = ctk.CTk()
                break
            except tk.TclError as exc:
                error = exc
                time.sleep(0.2)
        else:
            raise unittest.SkipTest(f"no display available: {error}")
        _root.withdraw()
    clear_root()
    return _root


def clear_root() -> None:
    for child in _root.winfo_children():
        child.destroy()
