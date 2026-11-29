"""Signer tests. Run from the repo root:  python3 -m unittest discover -s signer -v"""

import os
import tempfile
import unittest

from keystore import KeyReuseError, KeyStore
from lamport import (
    commitment,
    digest_bits,
    generate_keypair,
    sha256,
    sign_raw,
    verify,
    verify_with_commitment,
)

SEED = bytes(range(32))  # test-only seed, public
DIGEST = sha256(b"test digest")


class TestLamport(unittest.TestCase):
    def setUp(self):
        self.kp = generate_keypair(SEED, 0)

    def test_bit_order_matches_verifier(self):
        # Bit 0 is the top bit of byte 0; bit 8 is the top bit of byte 1.
        self.assertEqual(digest_bits(bytes([0x80]) + bytes(31))[0], 1)
        self.assertEqual(sum(digest_bits(bytes([0x80]) + bytes(31))), 1)
        self.assertEqual(digest_bits(bytes([0x00, 0x80]) + bytes(30))[8], 1)
        self.assertEqual(digest_bits(bytes([0x01]) + bytes(31))[7], 1)

    def test_zero_bit_reveals_zero_secret(self):
        sig = sign_raw(self.kp, bytes(32))
        self.assertEqual(sig, [s0 for s0, _ in self.kp.secret])
        sig = sign_raw(self.kp, b"\xff" * 32)
        self.assertEqual(sig, [s1 for _, s1 in self.kp.secret])

    def test_keygen_deterministic_and_distinct(self):
        self.assertEqual(generate_keypair(SEED, 0), self.kp)
        self.assertNotEqual(generate_keypair(SEED, 1).public, self.kp.public)
        self.assertNotEqual(generate_keypair(bytes(32), 0).public, self.kp.public)
        # All 512 secrets distinct.
        flat = [s for pair in self.kp.secret for s in pair]
        self.assertEqual(len(set(flat)), 512)

    def test_sign_verify_roundtrip(self):
        sig = sign_raw(self.kp, DIGEST)
        self.assertTrue(verify(self.kp.public, DIGEST, sig))
        self.assertTrue(verify_with_commitment(self.kp.public, DIGEST, sig, self.kp.commitment))

    def test_tampered_signature_rejected(self):
        sig = sign_raw(self.kp, DIGEST)
        sig[88] = bytes(32)
        self.assertFalse(verify(self.kp.public, DIGEST, sig))

    def test_other_digest_rejected(self):
        sig = sign_raw(self.kp, DIGEST)
        self.assertFalse(verify(self.kp.public, sha256(b"other"), sig))

    def test_commitment_binds_unused_half(self):
        pk = [list(p) for p in self.kp.public]
        pk[88][1] = bytes(32)
        self.assertNotEqual(commitment(pk), self.kp.commitment)

    def test_bad_lengths(self):
        with self.assertRaises(ValueError):
            digest_bits(bytes(31))
        with self.assertRaises(ValueError):
            generate_keypair(b"short", 0)


class TestKeyStore(unittest.TestCase):
    """Used-key tracking (timeline test A7)."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.state = os.path.join(self.dir.name, "state.json")

    def tearDown(self):
        self.dir.cleanup()

    def test_reuse_refused(self):
        ks = KeyStore(SEED, self.state)
        ks.sign(0, DIGEST)
        with self.assertRaises(KeyReuseError):
            ks.sign(0, sha256(b"second message"))

    def test_reuse_refused_after_restart(self):
        KeyStore(SEED, self.state).sign(0, DIGEST)
        ks2 = KeyStore(SEED, self.state)  # fresh process, same state file
        self.assertTrue(ks2.is_used(0))
        with self.assertRaises(KeyReuseError):
            ks2.sign(0, DIGEST)

    def test_next_unused_advances(self):
        ks = KeyStore(SEED, self.state)
        self.assertEqual(ks.next_unused(), 0)
        ks.sign(0, DIGEST)
        self.assertEqual(ks.next_unused(), 1)
        sig = ks.sign(1, DIGEST)
        self.assertTrue(verify(ks.keypair(1).public, DIGEST, sig))

    def test_used_marked_before_return(self):
        ks = KeyStore(SEED, self.state)
        ks.sign(3, DIGEST)
        with open(self.state) as f:
            self.assertIn("3", f.read())


if __name__ == "__main__":
    unittest.main()
