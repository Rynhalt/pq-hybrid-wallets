"""Lamport one-time signatures, matching src/Verifier.sol (LamportVerifier).

Format (agreed with the verifier):
  - Public key: 256 pairs of 32-byte hashes, pk[i] = (hash for bit 0, hash for bit 1).
  - Signature:  256 revealed 32-byte secrets, ordered by digest bit position.
  - Digest:     32 bytes, read first byte to last, leftmost (most significant) bit
                first within each byte. Bit 0 = top bit of byte 0.
  - Bit value b at position i reveals secret sk[i][b].
  - Hash:       SHA-256 of the raw 32-byte secret, pk[i][b] = sha256(sk[i][b]).
  - Commitment: sha256 of all 512 public-key hashes concatenated in order
                pk[0][0], pk[0][1], pk[1][0], ... (= sha256(abi.encode(publicKey))
                for bytes32[2][256] in Solidity).

Standard library only.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

N_BITS = 256
HASH_LEN = 32

# Domain separation label for deriving secrets from a seed.
_KDF_LABEL = b"PQWallet.lamport.v1"


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def digest_bits(digest: bytes) -> list[int]:
    """The 256 bits of `digest`, leftmost bit of byte 0 first (same as the verifier)."""
    if len(digest) != HASH_LEN:
        raise ValueError(f"digest must be {HASH_LEN} bytes, got {len(digest)}")
    return [(digest[i // 8] >> (7 - (i % 8))) & 1 for i in range(N_BITS)]


@dataclass(frozen=True)
class KeyPair:
    index: int
    secret: tuple[tuple[bytes, bytes], ...]  # 256 x (sk for bit 0, sk for bit 1)
    public: tuple[tuple[bytes, bytes], ...]  # 256 x (pk for bit 0, pk for bit 1)

    @property
    def commitment(self) -> bytes:
        return commitment(self.public)


def derive_secret(seed: bytes, index: int, position: int, bit: int) -> bytes:
    """One 32-byte secret, derived deterministically from the seed.

    HMAC-SHA256(seed, label || key index (8 bytes) || position (2 bytes) || bit (1 byte)).
    Deterministic so a key can be re-derived from the seed instead of stored.
    """
    msg = _KDF_LABEL + index.to_bytes(8, "big") + position.to_bytes(2, "big") + bytes([bit])
    return hmac.new(seed, msg, hashlib.sha256).digest()


def generate_keypair(seed: bytes, index: int) -> KeyPair:
    """Key pair number `index` derived from `seed`."""
    if len(seed) < 32:
        raise ValueError("seed must be at least 32 bytes")
    if index < 0:
        raise ValueError("index must be non-negative")
    secret = tuple(
        (derive_secret(seed, index, i, 0), derive_secret(seed, index, i, 1)) for i in range(N_BITS)
    )
    public = tuple((sha256(s0), sha256(s1)) for s0, s1 in secret)
    return KeyPair(index=index, secret=secret, public=public)


def commitment(public: tuple[tuple[bytes, bytes], ...] | list) -> bytes:
    """sha256 over the 512 public-key hashes in order (matches computeCommitment)."""
    if len(public) != N_BITS:
        raise ValueError(f"public key must have {N_BITS} pairs")
    return sha256(b"".join(h0 + h1 for h0, h1 in public))


def sign_raw(keypair: KeyPair, digest: bytes) -> list[bytes]:
    """Reveal one secret per digest bit.

    Low-level: does NOT track key usage. Signing two different digests with the
    same key leaks enough secrets to forge. Use KeyStore.sign() in real flows.
    """
    return [keypair.secret[i][b] for i, b in enumerate(digest_bits(digest))]


def verify(public, digest: bytes, signature: list[bytes]) -> bool:
    """Python mirror of LamportVerifier.verify, for tests and sanity checks."""
    if len(signature) != N_BITS or len(public) != N_BITS:
        return False
    for i, b in enumerate(digest_bits(digest)):
        if sha256(signature[i]) != public[i][b]:
            return False
    return True


def verify_with_commitment(public, digest: bytes, signature: list[bytes], expected: bytes) -> bool:
    """Python mirror of LamportVerifier.verifyWithCommitment."""
    return commitment(public) == expected and verify(public, digest, signature)
