"""Key providers: where CA private keys live.

The database only ever stores a provider name and an opaque reference. `load` returns an
object with the interface of a pyca/cryptography private key; an HSM provider returns one
whose `sign` runs inside the token, so callers never notice the difference.
"""
from __future__ import annotations

import os
import re
import uuid
from pathlib import Path
from typing import Any, Protocol

from cryptography.hazmat.primitives import serialization

from mjolnir.pki.algorithms import Algorithm


class KeyUnavailable(Exception):
    """A CA key could not be created or opened."""


class KeyProvider(Protocol):
    name: str

    def generate(self, algorithm: Algorithm) -> tuple[str, Any]:
        """Create a key; returns its reference and the usable key."""

    def load(self, ref: str) -> Any: ...

    def delete(self, ref: str) -> None:
        """Remove a key that was never put to use (its CA was not saved)."""


_REF = re.compile(r"[0-9a-f]{32}")


class FileKeyProvider:
    """One passphrase-encrypted PKCS#8 file per key, readable only by the service user."""

    name = "file"

    def __init__(self, directory: str | Path, passphrase: str) -> None:
        if not passphrase:
            raise ValueError("The file key provider needs a passphrase")
        self._dir = Path(directory)
        self._passphrase = passphrase.encode()

    def _path(self, ref: str) -> Path:
        if not _REF.fullmatch(ref):
            raise KeyUnavailable("Malformed key reference")
        return self._dir / f"{ref}.key"

    def generate(self, algorithm: Algorithm) -> tuple[str, Any]:
        key = algorithm.generate()
        data = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(self._passphrase),
        )
        ref = uuid.uuid4().hex
        self._dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(self._path(ref), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        # The directory entry must survive a crash too: losing a CA key is unrecoverable.
        dir_fd = os.open(self._dir, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        return ref, key

    def load(self, ref: str) -> Any:
        try:
            return serialization.load_pem_private_key(
                self._path(ref).read_bytes(), self._passphrase
            )
        except FileNotFoundError:
            raise KeyUnavailable("The CA's key file is missing") from None
        except ValueError:
            raise KeyUnavailable("The CA's key could not be decrypted") from None

    def delete(self, ref: str) -> None:
        self._path(ref).unlink(missing_ok=True)
