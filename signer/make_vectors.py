"""Write shared Lamport test vectors to test/vectors/lamport.json.

Run from the repo root:  python3 signer/make_vectors.py
The Foundry test test/LamportVectors.t.sol checks every case against LamportVerifier,
so if signer and verifier ever disagree, `forge test` fails.

Uses a fixed, public, test-only seed. Never put a real seed in this file.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from lamport import generate_keypair, sha256, sign_raw, verify_with_commitment  # noqa: E402

SEED = sha256(b"PQWallet test vectors - public, test only")
OUT = Path(__file__).resolve().parent.parent / "test" / "vectors" / "lamport.json"


def hx(b: bytes) -> str:
    return "0x" + b.hex()


CASES = [
    ("all zero bits", bytes(32)),
    ("all one bits", b"\xff" * 32),
    ("only bit 0 set (top bit of byte 0)", bytes([0x80]) + bytes(31)),
    ("only bit 8 set (top bit of byte 1)", bytes([0x00, 0x80]) + bytes(30)),
    ("mixed: sha256('vector-1')", sha256(b"vector-1")),
]


def main() -> None:
    cases = []
    for key_index, (name, digest) in enumerate(CASES):
        kp = generate_keypair(SEED, key_index)  # fresh key per case: one-time use
        sig = sign_raw(kp, digest)
        assert verify_with_commitment(kp.public, digest, sig, kp.commitment)
        cases.append(
            {
                "name": name,
                "keyIndex": key_index,
                "digest": hx(digest),
                # Flat list of 512: pk[0][0], pk[0][1], pk[1][0], ... (commitment order)
                "publicKey": [hx(h) for pair in kp.public for h in pair],
                "signature": [hx(s) for s in sig],
                "commitment": hx(kp.commitment),
            }
        )

    doc = {
        "description": "Lamport vectors from signer/make_vectors.py. Do not edit by hand.",
        "seed": hx(SEED),
        "count": len(cases),
        "cases": cases,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(doc, indent=2) + "\n")
    print(f"wrote {len(cases)} cases to {OUT}")


if __name__ == "__main__":
    main()
