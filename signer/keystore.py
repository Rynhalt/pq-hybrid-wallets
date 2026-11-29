"""Used-key tracking: each Lamport key index signs at most once.

The used index is written to disk BEFORE the signature is returned, so a crash
after signing can never lead to the same key signing a second digest.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from lamport import KeyPair, generate_keypair, sign_raw


class KeyReuseError(Exception):
    """Raised when asked to sign with a key index that was already used."""


class KeyStore:
    def __init__(self, seed: bytes, state_path: str | os.PathLike):
        self._seed = seed
        self._path = Path(state_path)
        self._used: set[int] = set()
        if self._path.exists():
            data = json.loads(self._path.read_text())
            self._used = set(data.get("used", []))

    @property
    def used(self) -> set[int]:
        return set(self._used)

    def is_used(self, index: int) -> bool:
        return index in self._used

    def next_unused(self) -> int:
        i = 0
        while i in self._used:
            i += 1
        return i

    def keypair(self, index: int) -> KeyPair:
        """Public info is safe to hand out for any index (e.g. to commit to the next key)."""
        return generate_keypair(self._seed, index)

    def sign(self, index: int, digest: bytes) -> list[bytes]:
        if index in self._used:
            raise KeyReuseError(f"key {index} was already used to sign")
        kp = generate_keypair(self._seed, index)
        # Mark used and persist first; only then reveal secrets.
        self._used.add(index)
        self._save()
        return sign_raw(kp, digest)

    def _save(self) -> None:
        # Write to a temp file and rename, so the state file is never half-written.
        self._path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self._path.parent, prefix=".keystore-")
        with os.fdopen(fd, "w") as f:
            json.dump({"used": sorted(self._used)}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self._path)
