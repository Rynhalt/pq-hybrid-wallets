# Python signer

Generates one-time Lamport keys from a seed, signs 32-byte digests, and marks each
key as used before returning a signature. Standard library only (Python 3.9+), no installs.

| File | What it does |
| --- | --- |
| `lamport.py` | Key generation, signing, commitment, and a Python mirror of the Solidity verifier |
| `keystore.py` | Used-key tracking: a key index signs at most once, persisted to a JSON state file |
| `make_vectors.py` | Writes shared test vectors to `test/vectors/lamport.json` |
| `test_signer.py` | Unit tests, including key-reuse refusal (timeline test A7) |

## Format (matches `src/Verifier.sol`)

- Public key: 256 pairs of SHA-256 hashes, 0 hash first, `pk[i][b] = sha256(sk[i][b])`.
- Signature: 256 revealed 32-byte secrets in digest bit order.
- Digest bits: first byte to last, leftmost bit first. Bit 0 = top bit of byte 0. Bit value `b` reveals `sk[i][b]`.
- Commitment: `sha256` of the 512 hashes in order `pk[0][0], pk[0][1], pk[1][0], ...`
  (equals `computeCommitment` = `sha256(abi.encode(publicKey))`).
- Secrets: `HMAC-SHA256(seed, "PQWallet.lamport.v1" || index (8 B) || position (2 B) || bit (1 B))`.

## Commands (from the repo root)

```bash
python3 -m unittest discover -s signer -v   # signer tests
python3 signer/make_vectors.py              # regenerate test/vectors/lamport.json
forge test --match-contract LamportVectorsTest -vv   # verifier accepts signer output
```

## Usage

```python
import sys; sys.path.insert(0, "signer")
from keystore import KeyStore

ks = KeyStore(seed=my_seed_bytes, state_path="signer_state.json")
i = ks.next_unused()
pk = ks.keypair(i).public          # give to the wallet (or its commitment: ks.keypair(i).commitment)
sig = ks.sign(i, digest32)         # raises KeyReuseError if key i was already used
```

The vectors use a fixed, public, test-only seed. Never commit a real seed or state file.
