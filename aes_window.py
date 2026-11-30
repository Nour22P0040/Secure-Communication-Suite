"""CustomTkinter panel for the AES-256-GCM module.

``AESFrame`` is a self-contained CTkFrame. main.py places it in the app window,
and later modules (keys, chat, security info) are added the same way.

Threading rule: Tk widgets are touched only on the GUI thread. File jobs run in
a background thread and report progress through a queue that the GUI polls with
``after()``.
"""

from __future__ import annotations

import queue
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Callable, Optional

import customtkinter as ctk

from aes_cipher import (
    KEY_SIZE,
    AESCipherError,
    DecryptionError,
    b64decode,
    b64encode,
    decrypt_message,
    encrypt_message,
    generate_key,
    key_fingerprint,
    validate_key,
)
from file_encryption import NotEncryptedFileError, decrypt_file, encrypt_file

WRONG_KEY_HINT = ("Most likely the key differs from the one used to encrypt (check the key fingerprint), "
                  "or the data was modified.")

MONO = "Consolas" if sys.platform == "win32" else "Menlo" if sys.platform == "darwin" else "DejaVu Sans Mono"
OK_COLOR = ("#1b7f3b", "#4cd07d")
ERR_COLOR = ("#b3261e", "#ff6b6b")
INFO_COLOR = ("gray30", "gray70")
ENC_EXT = ".scs"


class AESFrame(ctk.CTkFrame):
    """Key bar + tabs for text and file encryption."""

    def __init__(self, master, **kwargs) -> None:
        super().__init__(master, fg_color="transparent", **kwargs)
        self.mono = ctk.CTkFont(family=MONO, size=13)
        self._jobs: "queue.Queue[tuple]" = queue.Queue()
        self._busy = False

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        title = ctk.CTkLabel(self, text="AES-256-GCM Block Cipher", font=ctk.CTkFont(size=22, weight="bold"))
        title.grid(row=0, column=0, sticky="w", padx=4, pady=(0, 8))

        self._build_key_bar().grid(row=1, column=0, sticky="ew", pady=(0, 10))

        tabs = ctk.CTkTabview(self)
        tabs.grid(row=2, column=0, sticky="nsew")
        self._build_text_tab(tabs.add("Text messages"))
        self._build_file_tab(tabs.add("Files"))

        self.status = ctk.CTkLabel(self, text="Generate or paste a 256-bit key to begin.",
                                   text_color=INFO_COLOR, anchor="w")
        self.status.grid(row=3, column=0, sticky="ew", padx=4, pady=(8, 0))

    # ------------------------------------------------------------------ key bar
    def _build_key_bar(self) -> ctk.CTkFrame:
        bar = ctk.CTkFrame(self)
        bar.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(bar, text="Key (Base64)", font=ctk.CTkFont(weight="bold")).grid(
            row=0, column=0, padx=(14, 8), pady=12)
        self.key_entry = ctk.CTkEntry(bar, font=self.mono, show="•",
                                      placeholder_text="44-character Base64 key")
        self.key_entry.grid(row=0, column=1, sticky="ew", pady=12)
        self.key_entry.bind("<KeyRelease>", lambda _e: self._update_key_badge())

        self.show_key = tk.BooleanVar(value=False)
        ctk.CTkCheckBox(bar, text="Show", width=60, variable=self.show_key,
                        command=self._toggle_key).grid(row=0, column=2, padx=8)
        ctk.CTkButton(bar, text="Generate", width=90, command=self._generate_key).grid(row=0, column=3, padx=4)
        ctk.CTkButton(bar, text="Copy", width=60, fg_color="gray40", hover_color="gray30",
                      command=lambda: self._copy(self.key_entry.get(), "Key")).grid(row=0, column=4, padx=(4, 8))
        self.key_badge = ctk.CTkLabel(bar, text="no key", width=130, text_color=INFO_COLOR, font=self.mono)
        self.key_badge.grid(row=0, column=5, padx=(0, 14))
        return bar

    def _toggle_key(self) -> None:
        self.key_entry.configure(show="" if self.show_key.get() else "•")

    def _generate_key(self, confirm: bool = True) -> None:
        if confirm and self.key_entry.get().strip() and not messagebox.askyesno(
                "Replace key?",
                "A key is already loaded. Anything encrypted with it can only be decrypted with that "
                "same key.\n\nCopy it first if you still need it.\n\nReplace it with a new key?",
                icon="warning"):
            return
        key = generate_key()
        self.key_entry.delete(0, "end")
        self.key_entry.insert(0, b64encode(key))
        self._update_key_badge()
        self._set_status(f"New 256-bit key generated (fingerprint {key_fingerprint(key)}). "
                         "Share it only over a secure channel.", OK_COLOR)

    def _update_key_badge(self) -> None:
        text = self.key_entry.get().strip()
        if not text:
            self.key_badge.configure(text="no key", text_color=INFO_COLOR)
            return
        try:
            fp = key_fingerprint(self._read_key())
            self.key_badge.configure(text=f"✓ {fp}", text_color=OK_COLOR)
        except ValueError:
            self.key_badge.configure(text="✗ invalid", text_color=ERR_COLOR)

    def _read_key(self) -> bytes:
        """Parse the key field. Raises ValueError with a safe message."""
        try:
            return validate_key(b64decode(self.key_entry.get().strip()))
        except ValueError:
            raise ValueError(f"Key must be {KEY_SIZE} bytes, Base64-encoded (44 characters).") from None

    # ---------------------------------------------------------------- text tab
    def _build_text_tab(self, tab) -> None:
        tab.grid_columnconfigure((0, 1), weight=1, uniform="col")
        tab.grid_rowconfigure(1, weight=1)
        tab.grid_rowconfigure(4, weight=1)

        # Left: plaintext input
        ctk.CTkLabel(tab, text="Plaintext", font=ctk.CTkFont(weight="bold")).grid(
            row=0, column=0, sticky="w", padx=6)
        self.plain_box = ctk.CTkTextbox(tab, wrap="word")
        self.plain_box.grid(row=1, column=0, rowspan=3, sticky="nsew", padx=6, pady=(2, 6))

        # Right: ciphertext, nonce, tag
        ctk.CTkLabel(tab, text="Ciphertext (Base64)", font=ctk.CTkFont(weight="bold")).grid(
            row=0, column=1, sticky="w", padx=6)
        self.ct_box = ctk.CTkTextbox(tab, wrap="char", font=self.mono)
        self.ct_box.grid(row=1, column=1, sticky="nsew", padx=6, pady=(2, 6))
        self.nonce_entry = self._labeled_entry(tab, 2, "Nonce", "12 bytes, Base64")
        self.tag_entry = self._labeled_entry(tab, 3, "Tag", "16 bytes, Base64")

        # AAD + buttons
        row = ctk.CTkFrame(tab, fg_color="transparent")
        row.grid(row=5, column=0, columnspan=2, sticky="ew", padx=6, pady=6)
        row.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(row, text="AAD (optional)").grid(row=0, column=0, padx=(0, 8))
        self.aad_entry = ctk.CTkEntry(row, placeholder_text="Authenticated but not encrypted, e.g. alice->bob #1")
        self.aad_entry.grid(row=0, column=1, sticky="ew")
        ctk.CTkButton(row, text="Encrypt  →", width=110, command=self._encrypt_text).grid(row=0, column=2, padx=(10, 4))
        ctk.CTkButton(row, text="←  Decrypt", width=110, command=self._decrypt_text).grid(row=0, column=3, padx=4)
        ctk.CTkButton(row, text="Clear", width=70, fg_color="gray40", hover_color="gray30",
                      command=self._clear_text).grid(row=0, column=4, padx=(4, 0))

        # Bottom: recovered plaintext
        ctk.CTkLabel(tab, text="Recovered plaintext", font=ctk.CTkFont(weight="bold")).grid(
            row=6, column=0, columnspan=2, sticky="w", padx=6)
        self.recovered_box = ctk.CTkTextbox(tab, height=90, wrap="word", state="disabled")
        self.recovered_box.grid(row=7, column=0, columnspan=2, sticky="nsew", padx=6, pady=(2, 6))

    def _labeled_entry(self, tab, row: int, label: str, hint: str) -> ctk.CTkEntry:
        frame = ctk.CTkFrame(tab, fg_color="transparent")
        frame.grid(row=row, column=1, sticky="ew", padx=6, pady=3)
        frame.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(frame, text=label, width=50, anchor="w").grid(row=0, column=0)
        entry = ctk.CTkEntry(frame, font=self.mono, placeholder_text=hint)
        entry.grid(row=0, column=1, sticky="ew")
        ctk.CTkButton(frame, text="Copy", width=50, fg_color="gray40", hover_color="gray30",
                      command=lambda: self._copy(entry.get(), label)).grid(row=0, column=2, padx=(6, 0))
        return entry

    def _aad(self) -> Optional[bytes]:
        text = self.aad_entry.get()
        return text.encode("utf-8") if text else None

    def _encrypt_text(self) -> None:
        try:
            key = self._read_key()
        except ValueError as exc:
            return self._set_status(str(exc), ERR_COLOR)
        plaintext = self.plain_box.get("1.0", "end-1c")
        pkg = encrypt_message(key, plaintext, self._aad())  # fresh nonce every click
        self._set_text(self.ct_box, b64encode(pkg.ciphertext))
        self._set_entry(self.nonce_entry, b64encode(pkg.nonce))
        self._set_entry(self.tag_entry, b64encode(pkg.tag))
        self._set_status(f"Encrypted {len(plaintext.encode())} bytes with a fresh 96-bit nonce.", OK_COLOR)

    def _decrypt_text(self) -> None:
        try:
            key = self._read_key()
        except ValueError as exc:
            return self._set_status(str(exc), ERR_COLOR)
        try:
            ct = b64decode(self.ct_box.get("1.0", "end-1c"))
            nonce = b64decode(self.nonce_entry.get())
            tag = b64decode(self.tag_entry.get())
        except ValueError:
            return self._set_status("Ciphertext, nonce and tag must be valid Base64.", ERR_COLOR)
        try:
            data = decrypt_message(key, ct, nonce, tag, self._aad())
        except DecryptionError:
            self._set_text(self.recovered_box, "", readonly=True)
            return self._set_status("✗ INVALID: authentication failed. Check the key fingerprint and that the "
                                    "AAD matches exactly; otherwise the data was modified.", ERR_COLOR)
        try:
            shown = data.decode("utf-8")
        except UnicodeDecodeError:
            shown = f"(binary data, {len(data)} bytes, hex)\n{data.hex()}"
        self._set_text(self.recovered_box, shown, readonly=True)
        self._set_status("✓ AUTHENTICATED: tag verified, message is intact.", OK_COLOR)

    def _clear_text(self) -> None:
        for box in (self.plain_box, self.ct_box):
            self._set_text(box, "")
        self._set_text(self.recovered_box, "", readonly=True)
        for entry in (self.nonce_entry, self.tag_entry, self.aad_entry):
            entry.delete(0, "end")
        self._set_status("Cleared.", INFO_COLOR)

    # ---------------------------------------------------------------- file tab
    def _build_file_tab(self, tab) -> None:
        tab.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(tab, text="Files are processed in 64 KiB chunks, so large files never load fully into memory.\n"
                               f"Encrypted files use the {ENC_EXT} extension. Decrypted output is written only "
                               "after the authentication tag is verified.",
                     justify="left", text_color=INFO_COLOR).grid(row=0, column=0, columnspan=3, sticky="w",
                                                                 padx=6, pady=(4, 14))
        self.in_entry = self._path_row(tab, 1, "Input file", self._browse_input)
        self.out_entry = self._path_row(tab, 2, "Output file", self._browse_output)

        btns = ctk.CTkFrame(tab, fg_color="transparent")
        btns.grid(row=3, column=0, columnspan=3, sticky="w", padx=6, pady=14)
        self.enc_file_btn = ctk.CTkButton(btns, text="Encrypt file", width=140,
                                          command=lambda: self._start_file_job(encrypt=True))
        self.enc_file_btn.grid(row=0, column=0, padx=(0, 8))
        self.dec_file_btn = ctk.CTkButton(btns, text="Decrypt file", width=140,
                                          command=lambda: self._start_file_job(encrypt=False))
        self.dec_file_btn.grid(row=0, column=1)

        self.progress = ctk.CTkProgressBar(tab)
        self.progress.grid(row=4, column=0, columnspan=3, sticky="ew", padx=6)
        self.progress.set(0)
        self.progress_label = ctk.CTkLabel(tab, text="", text_color=INFO_COLOR)
        self.progress_label.grid(row=5, column=0, columnspan=3, sticky="w", padx=6)

    def _path_row(self, tab, row: int, label: str, browse: Callable) -> ctk.CTkEntry:
        ctk.CTkLabel(tab, text=label, width=90, anchor="w").grid(row=row, column=0, padx=6, pady=4)
        entry = ctk.CTkEntry(tab)
        entry.grid(row=row, column=1, sticky="ew", pady=4)
        ctk.CTkButton(tab, text="Browse…", width=90, command=browse).grid(row=row, column=2, padx=6, pady=4)
        return entry

    def _browse_input(self) -> None:
        path = filedialog.askopenfilename(title="Choose input file")
        if not path:
            return
        self._set_entry(self.in_entry, path)
        p = Path(path)
        suggested = p.with_suffix("") if p.suffix == ENC_EXT else p.with_name(p.name + ENC_EXT)
        self._set_entry(self.out_entry, str(suggested))

    def _browse_output(self) -> None:
        path = filedialog.asksaveasfilename(title="Save output as")
        if path:
            self._set_entry(self.out_entry, path)

    def _start_file_job(self, encrypt: bool) -> None:
        if self._busy:
            return
        try:
            key = self._read_key()
        except ValueError as exc:
            return self._set_status(str(exc), ERR_COLOR)
        src, dst = self.in_entry.get().strip(), self.out_entry.get().strip()
        if not src or not dst:
            return self._set_status("Choose both an input and an output file.", ERR_COLOR)
        if Path(dst).exists() and not messagebox.askyesno("Overwrite?", f"{dst}\nalready exists. Overwrite it?"):
            return

        self._set_busy(True)
        self.progress.set(0)
        verb = "Encrypting" if encrypt else "Decrypting"
        self._set_status(f"{verb}…", INFO_COLOR)
        func = encrypt_file if encrypt else decrypt_file

        def progress(done: int, total: int) -> None:
            self._jobs.put(("progress", done, total))

        def job() -> None:
            try:
                func(key, src, dst, progress=progress)
                self._jobs.put(("done", encrypt, dst, key_fingerprint(key)))
            except NotEncryptedFileError:
                self._jobs.put(("error", f"✗ This is not an SCS-encrypted file. Choose the {ENC_EXT} file "
                                         "produced by 'Encrypt file'. No output was written."))
            except DecryptionError:
                self._jobs.put(("error", f"✗ INVALID: authentication failed. {WRONG_KEY_HINT} "
                                         "No output was written."))
            except (AESCipherError, OSError, ValueError) as exc:
                self._jobs.put(("error", f"Error: {exc}"))

        threading.Thread(target=job, name="file-crypto", daemon=True).start()
        self.after(50, self._poll_jobs)

    def _poll_jobs(self) -> None:
        finished = False
        try:
            while True:
                msg = self._jobs.get_nowait()
                if msg[0] == "progress":
                    _, done, total = msg
                    self.progress.set(done / total if total else 1)
                    self.progress_label.configure(text=f"{_fmt_size(done)} / {_fmt_size(total)}")
                elif msg[0] == "done":
                    _, was_encrypt, dst, _fp = msg
                    self.progress.set(1)
                    if was_encrypt:
                        text = (f"Encrypted → {dst}   (key {msg[3]}: keep this key, "
                                "you need it to decrypt)")
                    else:
                        text = f"✓ Decrypted and authenticated → {dst}"
                    self._set_status(text, OK_COLOR)
                    finished = True
                elif msg[0] == "error":
                    self.progress.set(0)
                    self._set_status(msg[1], ERR_COLOR)
                    finished = True
        except queue.Empty:
            pass
        if finished:
            self._set_busy(False)
        else:
            self.after(50, self._poll_jobs)

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        state = "disabled" if busy else "normal"
        self.enc_file_btn.configure(state=state)
        self.dec_file_btn.configure(state=state)

    # ------------------------------------------------------------------ helpers
    def _set_status(self, text: str, color=INFO_COLOR) -> None:
        self.status.configure(text=text, text_color=color)

    def _copy(self, text: str, what: str) -> None:
        if not text:
            return self._set_status(f"{what} is empty.", ERR_COLOR)
        self.clipboard_clear()
        self.clipboard_append(text)
        self._set_status(f"{what} copied to clipboard.", INFO_COLOR)

    @staticmethod
    def _set_entry(entry: ctk.CTkEntry, text: str) -> None:
        entry.delete(0, "end")
        entry.insert(0, text)

    @staticmethod
    def _set_text(box: ctk.CTkTextbox, text: str, readonly: bool = False) -> None:
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", text)
        if readonly:
            box.configure(state="disabled")


def _fmt_size(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n} B"
