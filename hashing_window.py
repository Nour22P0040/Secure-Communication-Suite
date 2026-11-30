"""CustomTkinter panel for the SHA-256 hashing module.

``HashFrame`` is a self-contained CTkFrame registered in main.py, with three tabs:
hash a message, verify a received message against its original hash, and hash
a file. File hashing runs in a background thread and reports progress through a
queue that the GUI polls with ``after()``.
"""

from __future__ import annotations

import queue
import threading
from pathlib import Path
from tkinter import filedialog

import customtkinter as ctk

from gui_common import (
    ERR_COLOR, INFO_COLOR, MONO, OK_COLOR, SECONDARY_BTN, bold_label, fmt_size, get_text, set_entry,
)
from hashing import compare_hashes, hash_file, hash_message, verify_hash


class HashFrame(ctk.CTkFrame):
    """Tabs for message hashing, integrity verification and file hashing."""

    def __init__(self, master, **kwargs) -> None:
        super().__init__(master, fg_color="transparent", **kwargs)
        self.mono = ctk.CTkFont(family=MONO, size=13)
        self._jobs: "queue.Queue[tuple]" = queue.Queue()
        self._busy = False

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(self, text="SHA-256 Hashing", font=ctk.CTkFont(size=22, weight="bold")).grid(
            row=0, column=0, sticky="w", padx=4, pady=(0, 8))
        tabs = ctk.CTkTabview(self)
        tabs.grid(row=1, column=0, sticky="nsew")
        self._build_message_tab(tabs.add("Hash message"))
        self._build_verify_tab(tabs.add("Verify integrity"))
        self._build_file_tab(tabs.add("Hash file"))

        self.status = ctk.CTkLabel(self, text="SHA-256 maps any input to a fixed 256-bit fingerprint. "
                                              "Changing one character changes the whole hash.",
                                   text_color=INFO_COLOR, anchor="w", wraplength=820, justify="left")
        self.status.grid(row=2, column=0, sticky="ew", padx=4, pady=(8, 0))

    # ------------------------------------------------------------ hash message
    def _build_message_tab(self, tab) -> None:
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)
        bold_label(tab, "Message").grid(row=0, column=0, sticky="w", padx=6)
        self.msg_box = ctk.CTkTextbox(tab, wrap="word")
        self.msg_box.grid(row=1, column=0, sticky="nsew", padx=6, pady=(2, 8))
        # Live update makes the avalanche effect visible while typing.
        self.msg_box.bind("<KeyRelease>", lambda _e: self._hash_message())

        row = ctk.CTkFrame(tab, fg_color="transparent")
        row.grid(row=2, column=0, sticky="ew", padx=6, pady=(0, 8))
        row.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(row, text="SHA-256", width=70, anchor="w").grid(row=0, column=0)
        self.msg_hash = ctk.CTkEntry(row, font=self.mono, state="readonly")
        self.msg_hash.grid(row=0, column=1, sticky="ew")
        ctk.CTkButton(row, text="Hash", width=80, command=self._hash_message).grid(row=0, column=2, padx=(8, 4))
        ctk.CTkButton(row, text="Copy", width=60, command=lambda: self._copy(self.msg_hash.get(), "Hash"),
                      **SECONDARY_BTN).grid(row=0, column=3, padx=(4, 0))

    def _hash_message(self) -> None:
        message = get_text(self.msg_box)
        set_entry(self.msg_hash, hash_message(message))
        self._set_status(f"Hashed {len(message.encode('utf-8'))} bytes. Send this hash with the message "
                         "so the receiver can check it.", OK_COLOR)

    # ----------------------------------------------------------------- verify
    def _build_verify_tab(self, tab) -> None:
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)
        bold_label(tab, "Received message").grid(row=0, column=0, sticky="w", padx=6)
        self.recv_box = ctk.CTkTextbox(tab, wrap="word")
        self.recv_box.grid(row=1, column=0, sticky="nsew", padx=6, pady=(2, 8))

        row = ctk.CTkFrame(tab, fg_color="transparent")
        row.grid(row=2, column=0, sticky="ew", padx=6)
        row.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(row, text="Original hash", width=100, anchor="w").grid(row=0, column=0)
        self.expected_entry = ctk.CTkEntry(row, font=self.mono, placeholder_text="64 hex characters from the sender")
        self.expected_entry.grid(row=0, column=1, sticky="ew")
        ctk.CTkButton(row, text="Verify", width=90, command=self._verify).grid(row=0, column=2, padx=(8, 0))
        ctk.CTkLabel(row, text="Computed", width=100, anchor="w").grid(row=1, column=0, pady=(6, 0))
        self.computed_entry = ctk.CTkEntry(row, font=self.mono, state="readonly")
        self.computed_entry.grid(row=1, column=1, sticky="ew", pady=(6, 0))

        self.verdict = ctk.CTkLabel(tab, text="", font=ctk.CTkFont(size=18, weight="bold"))
        self.verdict.grid(row=3, column=0, sticky="w", padx=6, pady=10)
        ctk.CTkLabel(tab, text="A hash detects changes only if the original hash itself arrived unmodified "
                               "(another channel, or protected by a signature/MAC): an attacker who changes the "
                               "message can also recompute its hash.",
                     text_color=INFO_COLOR, justify="left", anchor="w", wraplength=780).grid(
            row=4, column=0, sticky="ew", padx=6, pady=(0, 6))

    def _verify(self) -> None:
        message = get_text(self.recv_box)
        expected = self.expected_entry.get()
        set_entry(self.computed_entry, hash_message(message))
        if not expected.strip():
            self.verdict.configure(text="")
            return self._set_status("Paste the original hash from the sender.", ERR_COLOR)
        if verify_hash(message, expected):
            self.verdict.configure(text="✓ MATCH: message is intact", text_color=OK_COLOR)
            self._set_status("The received message hashes to the original value.", OK_COLOR)
        else:
            self.verdict.configure(text="✗ MISMATCH: message was changed", text_color=ERR_COLOR)
            self._set_status("The hashes differ (or the original hash is not 64 hex characters). "
                             "Do not trust this message.", ERR_COLOR)

    # ------------------------------------------------------------------- file
    def _build_file_tab(self, tab) -> None:
        tab.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(tab, text="Files are read in 64 KiB chunks, so large files never load fully into memory.",
                     text_color=INFO_COLOR, anchor="w").grid(row=0, column=0, columnspan=3, sticky="w",
                                                             padx=6, pady=(4, 12))
        ctk.CTkLabel(tab, text="File", width=110, anchor="w").grid(row=1, column=0, padx=6, pady=4)
        self.file_entry = ctk.CTkEntry(tab)
        self.file_entry.grid(row=1, column=1, sticky="ew", pady=4)
        ctk.CTkButton(tab, text="Browse…", width=90, command=self._browse).grid(row=1, column=2, padx=6, pady=4)

        ctk.CTkLabel(tab, text="Expected hash", width=110, anchor="w").grid(row=2, column=0, padx=6, pady=4)
        self.file_expected = ctk.CTkEntry(tab, font=self.mono, placeholder_text="optional: compare with a published hash")
        self.file_expected.grid(row=2, column=1, columnspan=2, sticky="ew", padx=(0, 6), pady=4)

        self.hash_file_btn = ctk.CTkButton(tab, text="Hash file", width=140, command=self._start_file_hash)
        self.hash_file_btn.grid(row=3, column=0, columnspan=3, sticky="w", padx=6, pady=12)
        self.progress = ctk.CTkProgressBar(tab)
        self.progress.grid(row=4, column=0, columnspan=3, sticky="ew", padx=6)
        self.progress.set(0)
        self.progress_label = ctk.CTkLabel(tab, text="", text_color=INFO_COLOR)
        self.progress_label.grid(row=5, column=0, columnspan=3, sticky="w", padx=6)

        row = ctk.CTkFrame(tab, fg_color="transparent")
        row.grid(row=6, column=0, columnspan=3, sticky="ew", padx=6, pady=(8, 0))
        row.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(row, text="SHA-256", width=110, anchor="w").grid(row=0, column=0)
        self.file_hash = ctk.CTkEntry(row, font=self.mono, state="readonly")
        self.file_hash.grid(row=0, column=1, sticky="ew")
        ctk.CTkButton(row, text="Copy", width=60, command=lambda: self._copy(self.file_hash.get(), "File hash"),
                      **SECONDARY_BTN).grid(row=0, column=2, padx=(8, 0))

    def _browse(self) -> None:
        path = filedialog.askopenfilename(title="Choose file to hash")
        if path:
            set_entry(self.file_entry, path)

    def _start_file_hash(self) -> None:
        if self._busy:
            return
        path = self.file_entry.get().strip()
        if not path or not Path(path).is_file():
            return self._set_status("Choose an existing file.", ERR_COLOR)
        self._busy = True
        self.hash_file_btn.configure(state="disabled")
        self.progress.set(0)
        set_entry(self.file_hash, "")
        self._set_status(f"Hashing {Path(path).name}…", INFO_COLOR)

        def progress(done: int, total: int) -> None:
            self._jobs.put(("progress", done, total))

        def job() -> None:
            try:
                self._jobs.put(("done", hash_file(path, progress=progress)))
            except OSError as exc:
                self._jobs.put(("error", f"Could not read file: {exc}"))

        threading.Thread(target=job, name="file-hash", daemon=True).start()
        self.after(50, self._poll_jobs)

    def _poll_jobs(self) -> None:
        finished = False
        try:
            while True:
                msg = self._jobs.get_nowait()
                if msg[0] == "progress":
                    _, done, total = msg
                    self.progress.set(done / total if total else 1)
                    self.progress_label.configure(text=f"{fmt_size(done)} / {fmt_size(total)}")
                elif msg[0] == "done":
                    self.progress.set(1)
                    self._file_done(msg[1])
                    finished = True
                elif msg[0] == "error":
                    self.progress.set(0)
                    self._set_status(msg[1], ERR_COLOR)
                    finished = True
        except queue.Empty:
            pass
        if finished:
            self._busy = False
            self.hash_file_btn.configure(state="normal")
        else:
            self.after(50, self._poll_jobs)

    def _file_done(self, digest: str) -> None:
        set_entry(self.file_hash, digest)
        expected = self.file_expected.get().strip()
        if not expected:
            self._set_status("✓ File hashed.", OK_COLOR)
        elif compare_hashes(digest, expected):
            self._set_status("✓ MATCH: the file matches the expected hash.", OK_COLOR)
        else:
            self._set_status("✗ MISMATCH: the file differs from the expected hash. Do not trust it.", ERR_COLOR)

    # ------------------------------------------------------------------ helpers
    def _copy(self, text: str, what: str) -> None:
        if not text:
            return self._set_status(f"{what} is empty.", ERR_COLOR)
        self.clipboard_clear()
        self.clipboard_append(text)
        self._set_status(f"{what} copied to clipboard.", INFO_COLOR)

    def _set_status(self, text: str, color=INFO_COLOR) -> None:
        self.status.configure(text=text, text_color=color)

