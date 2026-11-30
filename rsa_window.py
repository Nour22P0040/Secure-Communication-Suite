"""CustomTkinter panel for the RSA-OAEP module.

``RSAFrame`` is a self-contained CTkFrame registered in main.py. One key is
loaded at a time:

* a key pair (generated, or an imported private key): can encrypt and decrypt;
* a public key only (for example a partner's, imported from a .pem file): can
  encrypt for that partner, cannot decrypt.

Key generation runs in a background thread; Tk widgets are touched only on the
GUI thread (the result is passed back through a queue polled with ``after()``).
"""

from __future__ import annotations

import base64
import binascii
import queue
import threading
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Optional

import customtkinter as ctk
from Crypto.PublicKey.RSA import RsaKey

from gui_common import (
    ERR_COLOR, INFO_COLOR, MONO, OK_COLOR, SECONDARY_BTN, bold_label, get_text, set_entry, set_text,
)
from rsa_cipher import (
    DEFAULT_KEY_SIZE,
    KEY_SIZES,
    MIN_PASSPHRASE_LENGTH,
    InvalidRSAKeyError,
    PrivateKeyLoadError,
    RSADecryptionError,
    decrypt_message,
    encrypt_message,
    export_private_key,
    export_public_key,
    generate_key_pair,
    import_key,
    max_plaintext_size,
    public_key_fingerprint,
)

PEM_TYPES = [("PEM key", "*.pem"), ("All files", "*.*")]


class RSAFrame(ctk.CTkFrame):
    """Key bar + tabs for encryption/decryption and sharing the public key."""

    def __init__(self, master, **kwargs) -> None:
        super().__init__(master, fg_color="transparent", **kwargs)
        self.mono = ctk.CTkFont(family=MONO, size=13)
        self.key: Optional[RsaKey] = None
        self._results: "queue.Queue[tuple]" = queue.Queue()
        self._busy = False

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        ctk.CTkLabel(self, text="RSA-OAEP Public-Key Cryptosystem", font=ctk.CTkFont(size=22, weight="bold")).grid(
            row=0, column=0, sticky="w", padx=4, pady=(0, 8))
        self._build_key_bar().grid(row=1, column=0, sticky="ew", pady=(0, 10))

        tabs = ctk.CTkTabview(self)
        tabs.grid(row=2, column=0, sticky="nsew")
        self._build_crypto_tab(tabs.add("Encrypt / Decrypt"))
        self._build_share_tab(tabs.add("My public key"))

        self.status = ctk.CTkLabel(self, text="Generate a key pair, or import a key (.pem) to begin.",
                                   text_color=INFO_COLOR, anchor="w", wraplength=820, justify="left")
        self.status.grid(row=3, column=0, sticky="ew", padx=4, pady=(8, 0))
        self._refresh_key_state()

    # ------------------------------------------------------------------ key bar
    def _build_key_bar(self) -> ctk.CTkFrame:
        bar = ctk.CTkFrame(self)
        bar.grid_columnconfigure(6, weight=1)

        ctk.CTkLabel(bar, text="Key size").grid(row=0, column=0, padx=(14, 6), pady=(12, 4))
        self.size_menu = ctk.CTkOptionMenu(bar, values=[str(s) for s in reversed(KEY_SIZES)], width=90)
        self.size_menu.set(str(DEFAULT_KEY_SIZE))
        self.size_menu.grid(row=0, column=1, pady=(12, 4))
        self.gen_btn = ctk.CTkButton(bar, text="Generate key pair", width=140, command=self._generate)
        self.gen_btn.grid(row=0, column=2, padx=(10, 4), pady=(12, 4))
        ctk.CTkButton(bar, text="Import key…", width=100, command=self._import_dialog).grid(
            row=0, column=3, padx=4, pady=(12, 4))
        self.export_pub_btn = ctk.CTkButton(bar, text="Export public…", width=110,
                                            command=lambda: self._export_dialog(private=False), **SECONDARY_BTN)
        self.export_pub_btn.grid(row=0, column=4, padx=4, pady=(12, 4))
        self.export_priv_btn = ctk.CTkButton(bar, text="Export private…", width=115,
                                             command=lambda: self._export_dialog(private=True), **SECONDARY_BTN)
        self.export_priv_btn.grid(row=0, column=5, padx=(4, 14), pady=(12, 4))

        ctk.CTkLabel(bar, text="Passphrase").grid(row=1, column=0, padx=(14, 6), pady=4)
        self.pass_entry = ctk.CTkEntry(bar, show="•", placeholder_text=(
            f"protects the private key file (export: at least {MIN_PASSPHRASE_LENGTH} characters)"))
        self.pass_entry.grid(row=1, column=1, columnspan=5, sticky="ew", padx=(0, 14), pady=4)

        self.key_info = ctk.CTkLabel(bar, text="", anchor="w", font=self.mono)
        self.key_info.grid(row=2, column=0, columnspan=7, sticky="ew", padx=14, pady=(4, 12))
        return bar

    def _refresh_key_state(self) -> None:
        key = self.key
        if key is None:
            self.key_info.configure(text="No key loaded", text_color=INFO_COLOR)
            info = "No key loaded."
            pem = ""
        else:
            kind = "Key pair (public + private)" if key.has_private() else "Public key only: can encrypt, not decrypt"
            self.key_info.configure(
                text=f"✓ RSA-{key.size_in_bits()}  {kind}  ·  fingerprint {public_key_fingerprint(key, short=True)}",
                text_color=OK_COLOR)
            info = f"Fingerprint (SHA-256):\n{public_key_fingerprint(key)}"
            pem = export_public_key(key).decode("ascii")
        set_text(self.pub_box, pem, readonly=True)
        self.fp_label.configure(text=info)
        has_priv = key is not None and key.has_private()
        self.export_pub_btn.configure(state="normal" if key is not None else "disabled")
        self.export_priv_btn.configure(state="normal" if has_priv else "disabled")
        self.decrypt_btn.configure(state="normal" if has_priv else "disabled")
        self._update_counter()

    def _set_key(self, key: RsaKey) -> None:
        self.key = key
        self._refresh_key_state()

    def _generate(self, confirm: bool = True) -> None:
        if self._busy:
            return
        if confirm and self.key is not None and self.key.has_private() and not messagebox.askyesno(
                "Replace key pair?",
                "A private key is loaded. Messages encrypted for it can only be decrypted with it.\n\n"
                "Export it first if you still need it.\n\nReplace it with a new key pair?", icon="warning"):
            return
        bits = int(self.size_menu.get())
        self._busy = True
        self.gen_btn.configure(state="disabled")
        self._set_status(f"Generating an RSA-{bits} key pair…", INFO_COLOR)

        def job() -> None:
            private_key, _public_key = generate_key_pair(bits)
            self._results.put(("key", private_key))

        threading.Thread(target=job, name="rsa-keygen", daemon=True).start()
        self.after(50, self._poll)

    def _poll(self) -> None:
        try:
            _, key = self._results.get_nowait()
        except queue.Empty:
            self.after(50, self._poll)
            return
        self._busy = False
        self.gen_btn.configure(state="normal")
        self._set_key(key)
        self._set_status(f"New RSA-{key.size_in_bits()} key pair generated. Share the public key; "
                         "export the private key with a passphrase to keep it.", OK_COLOR)

    # ----------------------------------------------------------- import/export
    def _import_dialog(self) -> None:
        path = filedialog.askopenfilename(title="Import RSA key", filetypes=PEM_TYPES)
        if path:
            self._import_file(path)

    def _import_file(self, path: str) -> None:
        try:
            data = Path(path).read_bytes()
        except OSError as exc:
            return self._set_status(f"Could not read file: {exc}", ERR_COLOR)
        try:
            key = import_key(data, self.pass_entry.get() or None)
        except PrivateKeyLoadError as exc:
            return self._set_status(f"✗ {exc}. Enter the passphrase used when the key was exported.", ERR_COLOR)
        except InvalidRSAKeyError as exc:
            return self._set_status(f"✗ {exc}.", ERR_COLOR)
        self._set_key(key)
        what = "private key (key pair)" if key.has_private() else "public key"
        self._set_status(f"Imported {what} from {Path(path).name}. Compare the fingerprint with its owner "
                         "before trusting it.", OK_COLOR)

    def _export_dialog(self, private: bool) -> None:
        if self.key is None:
            return
        if private and len(self.pass_entry.get()) < MIN_PASSPHRASE_LENGTH:
            return self._set_status(f"Enter a passphrase of at least {MIN_PASSPHRASE_LENGTH} characters "
                                    "to protect the private key.", ERR_COLOR)
        name = "private_key.pem" if private else "public_key.pem"
        path = filedialog.asksaveasfilename(title="Export private key" if private else "Export public key",
                                            initialfile=name, defaultextension=".pem", filetypes=PEM_TYPES)
        if path:
            self._export_file(path, private)

    def _export_file(self, path: str, private: bool) -> None:
        try:
            if private:
                data = export_private_key(self.key, self.pass_entry.get())
            else:
                data = export_public_key(self.key)
            Path(path).write_bytes(data)
        except (InvalidRSAKeyError, ValueError, OSError) as exc:
            return self._set_status(f"Export failed: {exc}", ERR_COLOR)
        what = "Password-protected private key" if private else "Public key"
        self._set_status(f"{what} saved to {path}", OK_COLOR)

    # ------------------------------------------------------- encrypt / decrypt
    def _build_crypto_tab(self, tab) -> None:
        tab.grid_columnconfigure((0, 1), weight=1, uniform="col")
        tab.grid_rowconfigure(1, weight=1)

        bold_label(tab, "Plaintext").grid(row=0, column=0, sticky="w", padx=6)
        self.plain_box = ctk.CTkTextbox(tab, wrap="word")
        self.plain_box.grid(row=1, column=0, sticky="nsew", padx=6, pady=(2, 2))
        self.plain_box.bind("<KeyRelease>", lambda _e: self._update_counter())
        self.counter = ctk.CTkLabel(tab, text="", text_color=INFO_COLOR, anchor="w")
        self.counter.grid(row=2, column=0, sticky="w", padx=6)

        bold_label(tab, "Ciphertext (Base64)").grid(row=0, column=1, sticky="w", padx=6)
        self.ct_box = ctk.CTkTextbox(tab, wrap="char", font=self.mono)
        self.ct_box.grid(row=1, column=1, sticky="nsew", padx=6, pady=(2, 2))
        ctk.CTkButton(tab, text="Copy", width=60, command=self._copy_ciphertext, **SECONDARY_BTN).grid(
            row=2, column=1, sticky="e", padx=6)

        row = ctk.CTkFrame(tab, fg_color="transparent")
        row.grid(row=3, column=0, columnspan=2, sticky="ew", padx=6, pady=8)
        row.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(row, text="Label (optional)").grid(row=0, column=0, padx=(0, 8))
        self.label_entry = ctk.CTkEntry(row, placeholder_text="OAEP label: must match when decrypting")
        self.label_entry.grid(row=0, column=1, sticky="ew")
        ctk.CTkButton(row, text="Encrypt  →", width=110, command=self._encrypt).grid(row=0, column=2, padx=(10, 4))
        self.decrypt_btn = ctk.CTkButton(row, text="←  Decrypt", width=110, command=self._decrypt)
        self.decrypt_btn.grid(row=0, column=3, padx=4)
        ctk.CTkButton(row, text="Clear", width=70, command=self._clear, **SECONDARY_BTN).grid(
            row=0, column=4, padx=(4, 0))

        bold_label(tab, "Recovered plaintext").grid(row=4, column=0, columnspan=2, sticky="w", padx=6)
        self.recovered_box = ctk.CTkTextbox(tab, height=80, wrap="word", state="disabled")
        self.recovered_box.grid(row=5, column=0, columnspan=2, sticky="nsew", padx=6, pady=(2, 6))

    def _label(self) -> Optional[bytes]:
        text = self.label_entry.get()
        return text.encode("utf-8") if text else None

    def _update_counter(self) -> None:
        used = len(get_text(self.plain_box).encode("utf-8"))
        if self.key is None:
            self.counter.configure(text=f"{used} bytes", text_color=INFO_COLOR)
            return
        limit = max_plaintext_size(self.key)
        self.counter.configure(text=f"{used} / {limit} bytes (RSA-OAEP limit for this key)",
                               text_color=ERR_COLOR if used > limit else INFO_COLOR)

    def _encrypt(self) -> None:
        if self.key is None:
            return self._set_status("Load a public key (or generate a key pair) first.", ERR_COLOR)
        try:
            ct = encrypt_message(self.key, get_text(self.plain_box), self._label())
        except ValueError as exc:
            return self._set_status(str(exc), ERR_COLOR)
        set_text(self.ct_box, base64.b64encode(ct).decode("ascii"))
        self._set_status(f"Encrypted with RSA-OAEP-SHA256 for key {public_key_fingerprint(self.key, short=True)} "
                         f"({len(ct)}-byte ciphertext). Only the matching private key can decrypt it.", OK_COLOR)

    def _decrypt(self) -> None:
        if self.key is None or not self.key.has_private():
            return self._set_status("Decryption needs the private key. Generate a pair or import your private key.",
                                    ERR_COLOR)
        try:
            ct = base64.b64decode("".join(get_text(self.ct_box).split()), validate=True)
        except (binascii.Error, ValueError):
            return self._set_status("Ciphertext must be valid Base64.", ERR_COLOR)
        try:
            data = decrypt_message(self.key, ct, self._label())
        except RSADecryptionError:
            set_text(self.recovered_box, "", readonly=True)
            return self._set_status("✗ Decryption failed: the message was encrypted for a different key, "
                                    "the label differs, or the ciphertext was modified.", ERR_COLOR)
        try:
            shown = data.decode("utf-8")
        except UnicodeDecodeError:
            shown = f"(binary data, {len(data)} bytes, hex)\n{data.hex()}"
        set_text(self.recovered_box, shown, readonly=True)
        self._set_status("✓ Decrypted with the private key.", OK_COLOR)

    def _clear(self) -> None:
        set_text(self.plain_box, "")
        set_text(self.ct_box, "")
        set_text(self.recovered_box, "", readonly=True)
        self.label_entry.delete(0, "end")
        self._update_counter()
        self._set_status("Cleared.", INFO_COLOR)

    # ------------------------------------------------------------- share tab
    def _build_share_tab(self, tab) -> None:
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)
        ctk.CTkLabel(tab, text="Send this public key to your partner. It is safe to share; the private key never "
                               "leaves this app unless you export it with a passphrase.",
                     text_color=INFO_COLOR, justify="left", anchor="w").grid(row=0, column=0, sticky="ew", padx=6,
                                                                               pady=(4, 6))
        self.pub_box = ctk.CTkTextbox(tab, wrap="char", font=self.mono, state="disabled")
        self.pub_box.grid(row=1, column=0, sticky="nsew", padx=6)
        bottom = ctk.CTkFrame(tab, fg_color="transparent")
        bottom.grid(row=2, column=0, sticky="ew", padx=6, pady=8)
        bottom.grid_columnconfigure(0, weight=1)
        self.fp_label = ctk.CTkLabel(bottom, text="", font=self.mono, justify="left", anchor="w")
        self.fp_label.grid(row=0, column=0, sticky="w")
        ctk.CTkButton(bottom, text="Copy public key", width=130, command=self._copy_public_key).grid(row=0, column=1)

    # ------------------------------------------------------------------ helpers
    def _copy_public_key(self) -> None:
        self._copy(get_text(self.pub_box), "Public key")

    def _copy_ciphertext(self) -> None:
        self._copy(get_text(self.ct_box), "Ciphertext")

    def _copy(self, text: str, what: str) -> None:
        if not text.strip():
            return self._set_status(f"{what} is empty.", ERR_COLOR)
        self.clipboard_clear()
        self.clipboard_append(text)
        self._set_status(f"{what} copied to clipboard.", INFO_COLOR)

    def _set_status(self, text: str, color=INFO_COLOR) -> None:
        self.status.configure(text=text, text_color=color)
