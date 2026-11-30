"""Chunked AES-256-GCM file encryption (streams, never loads the whole file).

Encrypted file format (version 1)::

    MAGIC "SCSAES" (6) | version (1) | nonce (12) | ciphertext (n) | tag (16)

* One fresh random nonce and one GCM stream per file.
* The 19-byte header is authenticated as associated data, so changing the
  magic, version or nonce is detected.
* Output is written to a temporary file in the destination folder and moved
  into place with ``os.replace`` only after success. When decrypting, that
  means the output file appears only after the tag has been verified.
  Tampered input never produces an output file.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Callable, Optional, Union

from aes_cipher import (
    NONCE_SIZE,
    TAG_SIZE,
    DecryptionError,
    new_gcm_cipher,
    validate_key,
)

__all__ = [
    "NotEncryptedFileError",
    "MAGIC",
    "VERSION",
    "HEADER_SIZE",
    "DEFAULT_CHUNK_SIZE",
    "MAX_PLAINTEXT_SIZE",
    "encrypt_file",
    "decrypt_file",
]

MAGIC = b"SCSAES"
VERSION = 1
HEADER_SIZE = len(MAGIC) + 1 + NONCE_SIZE
DEFAULT_CHUNK_SIZE = 64 * 1024
# GCM limit for one (key, nonce) pair: 2**39 - 256 bits = 2**36 - 32 bytes (~64 GiB).
MAX_PLAINTEXT_SIZE = 2**36 - 32

class NotEncryptedFileError(DecryptionError):
    """The input has no valid SCS header (wrong file chosen, or an unknown version).

    This only checks the public header format, so reporting it separately
    reveals nothing about the key. A wrong key or modified data still raises a
    plain DecryptionError.
    """

    def __init__(self, message: str = "Not an SCS-encrypted file (missing or unknown header)") -> None:
        super().__init__(message)


PathLike = Union[str, os.PathLike]
ProgressCallback = Callable[[int, int], None]  # (bytes_done, bytes_total)


def _check_paths(src: Path, dst: Path) -> None:
    if not src.is_file():
        raise FileNotFoundError(f"Input file not found: {src}")
    if dst.exists() and os.path.samefile(src, dst):
        raise ValueError("Input and output must be different files")


def _write_atomically(dst: Path, writer: Callable) -> None:
    """Call ``writer(fileobj)`` on a temp file next to ``dst``, then rename it.

    If anything fails, the temp file is deleted and ``dst`` is left unchanged.
    """
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".scs-", suffix=".tmp", dir=dst.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            writer(out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp_name, dst)
    except BaseException:
        try:
            os.remove(tmp_name)
        except OSError:
            pass
        raise


def encrypt_file(
    key: bytes,
    input_path: PathLike,
    output_path: PathLike,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    progress: Optional[ProgressCallback] = None,
) -> None:
    """Encrypt ``input_path`` into ``output_path`` chunk by chunk."""
    key = validate_key(key)
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    src, dst = Path(input_path), Path(output_path)
    _check_paths(src, dst)
    total = src.stat().st_size
    if total > MAX_PLAINTEXT_SIZE:
        raise ValueError("File too large for a single AES-GCM stream (~64 GiB max)")

    cipher = new_gcm_cipher(key)  # fresh random nonce for this file
    header = MAGIC + bytes([VERSION]) + cipher.nonce
    cipher.update(header)

    def writer(out) -> None:
        out.write(header)
        done = 0
        with open(src, "rb") as f:
            while chunk := f.read(chunk_size):
                out.write(cipher.encrypt(chunk))
                done += len(chunk)
                if progress:
                    progress(done, total)
        out.write(cipher.digest())
        if progress and total == 0:
            progress(0, 0)

    _write_atomically(dst, writer)


def decrypt_file(
    key: bytes,
    input_path: PathLike,
    output_path: PathLike,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    progress: Optional[ProgressCallback] = None,
) -> None:
    """Decrypt and verify ``input_path`` into ``output_path``.

    Raises DecryptionError if the file is not an SCS file, was modified or
    truncated, or the key is wrong. In that case ``output_path`` is not created
    and not changed.
    """
    key = validate_key(key)
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    src, dst = Path(input_path), Path(output_path)
    _check_paths(src, dst)
    total = src.stat().st_size
    if total < HEADER_SIZE + TAG_SIZE:
        raise NotEncryptedFileError()

    with open(src, "rb") as f:
        header = f.read(HEADER_SIZE)
        if header[: len(MAGIC)] != MAGIC or header[len(MAGIC)] != VERSION:
            raise NotEncryptedFileError()
        nonce = header[len(MAGIC) + 1 :]
        ct_total = total - HEADER_SIZE - TAG_SIZE
        f.seek(HEADER_SIZE + ct_total)
        tag = f.read(TAG_SIZE)

        cipher = new_gcm_cipher(key, nonce)
        cipher.update(header)

        def writer(out) -> None:
            f.seek(HEADER_SIZE)
            remaining = ct_total
            while remaining:
                chunk = f.read(min(chunk_size, remaining))
                if not chunk:  # file shrank while we were reading it
                    raise DecryptionError()
                out.write(cipher.decrypt(chunk))
                remaining -= len(chunk)
                if progress:
                    progress(ct_total - remaining, ct_total)
            try:
                cipher.verify(tag)
            except ValueError as exc:
                raise DecryptionError() from exc
            if progress and ct_total == 0:
                progress(0, 0)

        _write_atomically(dst, writer)
