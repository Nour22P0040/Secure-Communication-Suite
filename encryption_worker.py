"""Queue-based AES-256-GCM worker threads, based on the course skeleton.

The skeleton made ONE ``AES.new(key, AES.MODE_EAX)`` object in ``__init__`` and
used it for every message. That is wrong in two ways:

1. Security: every message would use the same key and nonce, which breaks
   both confidentiality and authenticity.
2. It crashes: PyCryptodome forbids ``encrypt()`` after ``digest()``, so the
   second message raises ``TypeError`` and the thread dies.

It also dropped the nonce (so nothing could be decrypted), kept the key hidden
inside the worker, and did not forward the stop signal.

The version here:
* creates a fresh cipher object and random nonce for every message
  (through aes_cipher.encrypt_message);
* outputs the full package (ciphertext, nonce, tag);
* takes the key from outside (later from key_manager), or generates one like
  the skeleton did and exposes it as ``worker.key``;
* never dies on a bad item: it outputs an error result instead;
* forwards the ``None`` stop signal and calls ``task_done()``.

Usage::

    plaintext_queue, ciphertext_queue = queue.Queue(), queue.Queue()
    worker = EncryptionWorker(plaintext_queue, ciphertext_queue, key)
    worker.start()
    plaintext_queue.put(b"hello")            # or (b"hello", aad)
    plaintext_queue.put(None)                # stop
    result = ciphertext_queue.get()          # WorkerResult(seq=0, value=EncryptedMessage(...))
    worker.join()
"""

from __future__ import annotations

import queue
import threading
from dataclasses import dataclass
from typing import Any, Optional, Union

from aes_cipher import (
    AESCipherError,
    EncryptedMessage,
    decrypt_message,
    encrypt_message,
    generate_key,
    validate_key,
)

__all__ = ["STOP", "WorkerResult", "EncryptionWorker", "DecryptionWorker"]

STOP = None  # sentinel; same as the skeleton


@dataclass(frozen=True)
class WorkerResult:
    """One output item. ``seq`` is the input position (0, 1, 2, ...)."""

    seq: int
    value: Union[EncryptedMessage, bytes, None] = None
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.error is None


class _CryptoWorker(threading.Thread):
    """Shared run loop: get item -> process -> put result, until STOP."""

    def __init__(
        self,
        input_queue: "queue.Queue[Any]",
        output_queue: "queue.Queue[Any]",
        key: Optional[bytes] = None,
        *,
        name: Optional[str] = None,
    ) -> None:
        super().__init__(name=name, daemon=True)
        self.input_queue = input_queue
        self.output_queue = output_queue
        self.key = validate_key(key) if key is not None else generate_key()
        self._seq = 0

    def run(self) -> None:
        while True:
            item = self.input_queue.get()
            try:
                if item is STOP:
                    self.output_queue.put(STOP)  # tell the consumer we are done
                    return
                self.output_queue.put(self._safe_process(item))
            finally:
                self.input_queue.task_done()

    def _safe_process(self, item: Any) -> WorkerResult:
        seq, self._seq = self._seq, self._seq + 1
        try:
            return WorkerResult(seq=seq, value=self._process(item))
        except AESCipherError as exc:
            return WorkerResult(seq=seq, error=str(exc))
        except (TypeError, ValueError) as exc:
            return WorkerResult(seq=seq, error=f"Invalid input: {exc}")

    def _process(self, item: Any):  # pragma: no cover - abstract
        raise NotImplementedError


class EncryptionWorker(_CryptoWorker):
    """Input items: ``plaintext`` or ``(plaintext, aad)``. Output value: EncryptedMessage."""

    def __init__(self, plaintext_queue, ciphertext_queue, key: Optional[bytes] = None, **kw) -> None:
        super().__init__(plaintext_queue, ciphertext_queue, key, **kw)
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue

    def _process(self, item: Any) -> EncryptedMessage:
        plaintext, aad = item if isinstance(item, tuple) else (item, None)
        return encrypt_message(self.key, plaintext, aad)  # fresh cipher + nonce


class DecryptionWorker(_CryptoWorker):
    """Input items: ``EncryptedMessage`` or ``(EncryptedMessage, aad)``. Output value: plaintext bytes.

    A tampered message gives ``WorkerResult(ok=False, error="Decryption failed...")``.
    """

    def __init__(self, ciphertext_queue, plaintext_queue, key: bytes, **kw) -> None:
        if key is None:
            raise ValueError("DecryptionWorker needs the key used for encryption")
        super().__init__(ciphertext_queue, plaintext_queue, key, **kw)
        self.ciphertext_queue = ciphertext_queue
        self.plaintext_queue = plaintext_queue

    def _process(self, item: Any) -> bytes:
        if isinstance(item, EncryptedMessage):
            package, aad = item, None
        elif isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], EncryptedMessage):
            package, aad = item
        else:
            raise TypeError("expected EncryptedMessage or (EncryptedMessage, aad)")
        return decrypt_message(self.key, *package, aad=aad)
